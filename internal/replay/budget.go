package replay

import "github.com/DavidBachmann/nightwatch/internal/site"

// budget bounds what Publish and RenderSite hold and write in all. Each
// bound applies while the files are built, so a replay over a bound stops
// before it uses more memory or writes a file.
type budget struct {
	// publicBytes bounds the files of a public replay, which Publish holds
	// in memory and RenderSite reads.
	publicBytes int64
	// caseViews bounds the case views of a run. The site holds a snapshot
	// of the case page for each one.
	caseViews int
	// activityEntries and activityBytes bound the Activity, which every
	// page of the site holds.
	activityEntries int
	activityBytes   int
	// siteBytes bounds the files of a site. internal/site refuses a larger
	// site when it loads it.
	siteBytes int64
}

// limits are the bounds of this package. Tests lower them.
var limits = budget{publicBytes: 256 << 20, caseViews: 256, activityEntries: 1000, activityBytes: 256 << 10,
	siteBytes: site.MaxSiteBytes}
