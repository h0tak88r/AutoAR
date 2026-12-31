package db

import "context"

const (
	// hostServiceRowsMax bounds the rows of one host: some answer on every port.
	hostServiceRowsMax = 64
	// scopedServiceRowsMax bounds the rows of one read.
	scopedServiceRowsMax = 2000
)

// ScopedHostServices returns the assets in the scope of a task that tell which services
// a host has, newest first: the rows of hosts, given by name or by address, and of the
// addresses that their names have, and with all the others that the task or a direct
// source has seen. When there are too many, the rows of the hosts themselves come before
// those of other names on their addresses, and each host keeps its newest ones.
// Every task shares the row of an address, so its bound names can be somebody else's:
// the caller shows only those it can place. Columns that can hold a login are not read.
//
// Of the others, those that only AutoAR knows are left out until a node is about them.
//
// The scope rules look at each row on its own, which is slow on the assets of every
// task. Here the few rows to look at are chosen first, under the name of the table.
func (s *AssetStore) ScopedHostServices(ctx context.Context, taskID int64, hosts []string, all bool) ([]*Asset, error) {
	if hosts == nil {
		hosts = []string{}
	}
	rows, err := s.db.QueryContext(ctx, `WITH assets AS (
  WITH `+directTaskContextCTE+`,
  asked AS (
    SELECT $2::text[] || ARRAY(
      SELECT ip FROM assets WHERE domain = ANY($2::text[]) AND ip <> ''
      UNION
      SELECT ip FROM assets WHERE type='ip' AND bound_domains && $2::text[] AND task_ids && ARRAY(SELECT task_id FROM context_tasks)
    ) AS hosts
  )
  SELECT * FROM (
    SELECT id, company_id, type, root_domain, domain, ip, task_ids, icp, app_icp, port, url, service_type, service_name, bound_domains, open_ports, extra,
           CASE WHEN domain IN (SELECT unnest(hosts) FROM asked) OR type='ip' AND ip IN (SELECT unnest(hosts) FROM asked) THEN 2
                WHEN ip IN (SELECT unnest(hosts) FROM asked) THEN 1 ELSE 0 END AS wanted,
           row_number() OVER (PARTITION BY domain, ip ORDER BY id DESC) AS nth
    FROM assets
    WHERE $3 AND type IN ('ip','service') AND task_ids && ARRAY(SELECT task_id FROM context_tasks)
         AND NOT EXISTS (SELECT 1 FROM assets a WHERE a.id=assets.id AND `+onlyAutoARKnows+`
           AND NOT EXISTS (SELECT 1 FROM exploration_anchors x WHERE x.asset_id=a.id))
       OR type IN ('root_domain','subdomain','ip','service') AND (domain = ANY((SELECT hosts FROM asked)::text[]) OR ip = ANY((SELECT hosts FROM asked)::text[]))
  ) r
  WHERE nth <= $4
  ORDER BY wanted DESC, nth, id DESC LIMIT $5
),`+scopeTargetCTE+`
SELECT id, type, COALESCE(domain,''), COALESCE(ip,''), port, COALESCE(service_type,''), COALESCE(service_name,''),
       array_to_json(bound_domains)::text, array_to_json(open_ports)::text
FROM assets WHERE id IN (SELECT id FROM target)
ORDER BY id DESC`, taskID, hosts, all, hostServiceRowsMax, scopedServiceRowsMax)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Asset
	for rows.Next() {
		var a Asset
		var bound, open []byte
		if err := rows.Scan(&a.ID, &a.Type, &a.Domain, &a.IP, &a.Port, &a.ServiceType, &a.ServiceName, &bound, &open); err != nil {
			return nil, err
		}
		unmarshalIfPresent(bound, &a.BoundDomains)
		unmarshalIfPresent(open, &a.OpenPorts)
		out = append(out, &a)
	}
	return out, rows.Err()
}
