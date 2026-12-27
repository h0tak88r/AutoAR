package db

// The hosts that AutoAR's records name, in small letters: a hunt picks its own of them and
// reads what stands there under the name of another program.

func FindingHosts() ([]string, error) {
	c, _, err := findingDB()
	if err != nil {
		return nil, err
	}
	return recordHosts(c, "findings")
}

func HuntCoverageHosts() ([]string, error) {
	c, err := huntCoverageDB()
	if err != nil {
		return nil, err
	}
	return recordHosts(c, "hunt_coverage")
}

func EngagementFactHosts() ([]string, error) {
	c, err := engagementFactsDB()
	if err != nil {
		return nil, err
	}
	return recordHosts(c, "engagement_facts")
}

func recordHosts(c triageConn, table string) (out []string, err error) {
	err = c.query(`SELECT DISTINCT LOWER(host) FROM `+table+` WHERE host <> ''`, func(r rowScanner) error {
		var host string
		err := r.Scan(&host)
		out = append(out, host)
		return err
	})
	return out, err
}

// EngagementFactsOn are the rows of all engagements on these hosts, the latest first.
func EngagementFactsOn(hosts []string) ([]EngagementFact, error) {
	if len(hosts) == 0 {
		return nil, nil
	}
	c, err := engagementFactsDB()
	if err != nil {
		return nil, err
	}
	cond, vals := platformIn("host", hosts)
	return queryEngagementFacts(c, cond+` ORDER BY updated_at DESC, id DESC`, vals...)
}
