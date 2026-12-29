package store

import "time"

// Each minute retains the last reading and sufficient statistics for exact
// sample-weighted summaries, even when the operator refreshes repeatedly.
func (s *Store) RecordResources(id string, at time.Time, values map[string]float64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for k, v := range values {
		_, err = tx.Exec(`INSERT INTO resource_history VALUES(?,?,?,?,?,?,?,?,1)
 ON CONFLICT(device_id,metric,minute) DO UPDATE SET
 value=CASE WHEN excluded.sampled>=sampled THEN excluded.value ELSE value END,
 sampled=max(sampled,excluded.sampled),low=min(low,excluded.low),high=max(high,excluded.high),
 total=total+excluded.total,n=n+1`, id, k, at.Unix()/60, at.UnixMilli(), v, v, v, v)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) PruneResources(now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec("DELETE FROM resource_history WHERE minute < ?", now.Unix()/60-43200)
	return err
}

func (s *Store) PruneDeviceResources(id string, now time.Time, days int) error {
	if days < 1 || days >= 30 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec("DELETE FROM resource_history WHERE device_id=? AND minute < ?", id, now.Unix()/60-int64(days*1440))
	return err
}

type ResourcePoint struct {
	At    int64   `json:"at"`
	Last  float64 `json:"last"`
	Min   float64 `json:"min"`
	Max   float64 `json:"max"`
	Mean  float64 `json:"mean"`
	Count int     `json:"count"`
}

func (s *Store) Resources(id string, now time.Time, minutes, step int64) (map[string][]ResourcePoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// SQLite returns the bare value from the row containing max(sampled)
	// only when there is a single extremum. Select it explicitly via a join.
	rows, err := s.db.Query(`WITH bins AS (
 SELECT metric,max(minute) AS last_min,min(low) AS lo,max(high) AS hi,sum(total)/sum(n) AS avg_value,sum(n) AS samples
 FROM resource_history WHERE device_id=? AND minute BETWEEN ? AND ? AND sampled>=? AND sampled<=?
 GROUP BY metric, minute / ?)
 SELECT b.metric,r.sampled,r.value,b.lo,b.hi,b.avg_value,b.samples FROM bins b JOIN resource_history r
 ON r.device_id=? AND r.metric=b.metric AND r.minute=b.last_min ORDER BY r.sampled`, id, now.Unix()/60-minutes, now.Unix()/60, now.UnixMilli()-minutes*60000, now.UnixMilli(), step, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]ResourcePoint{}
	for rows.Next() {
		var k string
		var p ResourcePoint
		if err := rows.Scan(&k, &p.At, &p.Last, &p.Min, &p.Max, &p.Mean, &p.Count); err != nil {
			return nil, err
		}
		out[k] = append(out[k], p)
	}
	return out, rows.Err()
}

func (s *Store) CPUTrend(id string, now time.Time) ([][2]float64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query("SELECT sampled,value FROM resource_history WHERE device_id=? AND metric='cpu' AND minute>=? AND sampled<=? ORDER BY minute DESC LIMIT 24", id, now.Unix()/60-1440, now.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var points [][2]float64
	for rows.Next() {
		var p [2]float64
		if err := rows.Scan(&p[0], &p[1]); err != nil {
			return nil, err
		}
		points = append(points, p)
	}
	return points, rows.Err()
}
