package demo

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// The sign-in client's schedule. A minute holds 14 attempts, one in each
// fourteenth of the minute, in the first half of its slot, so every
// minute counts the same attempts. One attempt a minute uses a wrong
// password.
const (
	signInsPerMinute = 14
	signInSlot       = time.Minute / signInsPerMinute
)

// The rare sign-ins. Each rare account signs in once per interval, at its
// own place in the interval, moved by up to a tenth of the interval either
// way. So two sign-ins of one account are 80 to 120 percent of the interval
// apart: 20 to 30 minutes by default.
const (
	defaultRareSignInInterval = 25 * time.Minute
	minRareSignInInterval     = time.Minute
	maxRareSignInInterval     = 24 * time.Hour
)

// signInAttempt is one planned sign-in. account indexes the familiar or,
// with rare, the rare accounts that have a password. reads is the number
// of account reads after a successful sign-in.
type signInAttempt struct {
	at            time.Time
	account       int
	rare          bool
	wrongPassword bool
	reads         int
}

// signInPlan returns the attempts of the minute that starts at minute,
// for accounts accounts in turn. It spreads the attempts with mix, as
// recordAt spreads record times, so the plan needs no random source.
func signInPlan(minute time.Time, accounts int) []signInAttempt {
	if accounts == 0 {
		return nil
	}
	m := uint64(minute.Unix() / 60)
	wrong := int(mix(^m) % signInsPerMinute)
	out := make([]signInAttempt, signInsPerMinute)
	for i := range out {
		n := m*signInsPerMinute + uint64(i)
		h := mix(n)
		out[i] = signInAttempt{
			at:            minute.Add(time.Duration(i)*signInSlot + time.Duration(h%uint64(signInSlot/2))),
			account:       int(n % uint64(accounts)),
			wrongPassword: i == wrong,
			reads:         1 + int(h>>40)%2,
		}
	}
	return out
}

// rareSignInPlan returns the rare attempts in the minute that starts at
// minute, for accounts rare accounts, in time order. Rare account k signs
// in once in each interval n, near the Unix time n*interval plus k
// intervals divided by accounts, so the accounts take turns. Like
// signInPlan, it needs no state and no random source.
func rareSignInPlan(minute time.Time, accounts int, interval time.Duration) []signInAttempt {
	iv, start := int64(interval), minute.UnixNano()
	end := start + int64(time.Minute)
	var out []signInAttempt
	for k := range accounts {
		base := int64(k) * iv / int64(accounts)
		// The attempt of interval n lies within a tenth of an interval of
		// n*iv + base, and an interval is at least a minute long, so only
		// the intervals from n0 to n0+2 can place one in this minute.
		n0 := (start - base) / iv
		for n := n0; n <= n0+2; n++ {
			shift := int64(mix(mix(uint64(n))^uint64(k))%uint64(iv/5)) - iv/10
			at := n*iv + base + shift
			if at >= start && at < end {
				out = append(out, signInAttempt{at: time.Unix(0, at).UTC(), account: k, rare: true, reads: 1})
			}
		}
	}
	slices.SortFunc(out, func(a, b signInAttempt) int { return a.at.Compare(b.at) })
	return out
}

// usableAccounts returns the accounts that have a password.
func usableAccounts(accounts []SignInAccount) []SignInAccount {
	var out []SignInAccount
	for _, a := range accounts {
		if a.Password != "" {
			out = append(out, a)
		}
	}
	return out
}

func (j *syncJob) rareInterval() time.Duration {
	if j.cfg.RareSignInInterval == 0 {
		return defaultRareSignInInterval
	}
	return time.Duration(j.cfg.RareSignInInterval)
}

// signIns runs the sign-in client until ctx ends. Each minute holds the
// familiar plan and the rare attempts that fall into it.
func (j *syncJob) signIns(ctx context.Context, familiar, rare []SignInAccount) {
	minute := j.wait.Now().UTC().Truncate(time.Minute).Add(time.Minute)
	for {
		plan := signInPlan(minute, len(familiar))
		if len(rare) > 0 {
			plan = append(plan, rareSignInPlan(minute, len(rare), j.rareInterval())...)
			slices.SortStableFunc(plan, func(a, b signInAttempt) int { return a.at.Compare(b.at) })
		}
		for _, at := range plan {
			if err := j.wait.SleepUntil(ctx, at.at); err != nil {
				return
			}
			acct := familiar
			if at.rare {
				acct = rare
			}
			j.wg.Go(func() { j.signIn(ctx, acct[at.account], at) })
		}
		minute = minute.Add(time.Minute)
	}
}

// signIn signs in once and reads the account with the session. Like fetch,
// it outlives ctx for up to the request timeout. It never logs a password,
// a token or a username.
func (j *syncJob) signIn(ctx context.Context, acct SignInAccount, at signInAttempt) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), syncRequestTimeout)
	defer cancel()
	base := strings.TrimSuffix(j.cfg.TargetURL, "/")
	password := acct.Password
	if at.wrongPassword {
		password = newToken()
	}
	status, sess, err := postLogin(ctx, j.client, base, acct.Username, password)
	if err != nil {
		j.log.Warn("sign-in failed", "err", err)
		return
	}
	if status != http.StatusOK {
		j.log.Info("sign-in", "status", status, "wrong_password", at.wrongPassword, "rare", at.rare)
		return
	}
	reads := 0
	for range at.reads {
		readStatus, err := getAccount(ctx, j.client, base, sess.SessionToken)
		if err != nil || readStatus != http.StatusOK {
			j.log.Warn("account read failed", "session_ref", sess.SessionRef, "status", readStatus, "err", err)
			break
		}
		reads++
	}
	j.log.Info("sign-in", "status", status, "wrong_password", at.wrongPassword, "rare", at.rare, "session_ref", sess.SessionRef, "account_reads", reads)
}

// postLogin signs in and returns the status and, on success, the session.
func postLogin(ctx context.Context, client *http.Client, base, username, password string) (int, sessionJSON, error) {
	body, err := json.Marshal(loginJSON{Username: username, Password: password})
	if err != nil {
		return 0, sessionJSON{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/auth/login", bytes.NewReader(body))
	if err != nil {
		return 0, sessionJSON{}, fmt.Errorf("build sign-in request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, sessionJSON{}, err
	}
	defer resp.Body.Close()
	var sess sessionJSON
	if resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&sess); err != nil {
			return 0, sessionJSON{}, fmt.Errorf("decode the sign-in answer: %w", err)
		}
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return 0, sessionJSON{}, fmt.Errorf("read the sign-in answer: %w", err)
	}
	return resp.StatusCode, sess, nil
}

// getAccount reads the account of a session and returns the status.
func getAccount(ctx context.Context, client *http.Client, base, token string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/account", nil)
	if err != nil {
		return 0, fmt.Errorf("build account request: %w", err)
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return 0, fmt.Errorf("read the account answer: %w", err)
	}
	return resp.StatusCode, nil
}
