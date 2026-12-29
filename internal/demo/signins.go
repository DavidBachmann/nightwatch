package demo

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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

// signInAttempt is one planned sign-in. account indexes the accounts that
// have a password. reads is the number of account reads after a successful
// sign-in.
type signInAttempt struct {
	at            time.Time
	account       int
	wrongPassword bool
	reads         int
}

// signInPlan returns the attempts of the minute that starts at minute,
// for accounts accounts in turn. It spreads the attempts with mix, as
// recordAt spreads record times, so the plan needs no random source.
func signInPlan(minute time.Time, accounts int) []signInAttempt {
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

// signInAccounts returns the sign-in accounts that have a password.
func (j *syncJob) signInAccounts() []SignInAccount {
	var out []SignInAccount
	for _, a := range j.cfg.SignInAccounts {
		if a.Password != "" {
			out = append(out, a)
		}
	}
	return out
}

// signIns runs the sign-in client until ctx ends.
func (j *syncJob) signIns(ctx context.Context, accounts []SignInAccount) {
	minute := j.wait.Now().UTC().Truncate(time.Minute).Add(time.Minute)
	for {
		for _, at := range signInPlan(minute, len(accounts)) {
			if err := j.wait.SleepUntil(ctx, at.at); err != nil {
				return
			}
			j.wg.Go(func() { j.signIn(ctx, accounts[at.account], at) })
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
		j.log.Info("sign-in", "status", status, "wrong_password", at.wrongPassword)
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
	j.log.Info("sign-in", "status", status, "wrong_password", at.wrongPassword, "session_ref", sess.SessionRef, "account_reads", reads)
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
