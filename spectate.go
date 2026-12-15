package main

// Spectate channel: a read-only live view of the arena rooms.
// Snapshot JSON at /api/spectate, page at /spectate polling it.
// The payload is the same real room/presence snapshot the status
// API serves, never invented match data.

import "strconv"

const spectatePage = `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
	`<title>Driftline spectate</title>` +
	`<link rel="stylesheet" href="/assets/game.css"></head><body>` +
	`<h1>Driftline spectate</h1><p id=s>Loading...</p>` +
	`<ol id=board></ol><p><a href="/">Play</a> - ` +
	`<a href="/leaderboard">Leaderboard</a> - ` +
	`<a href="/media">Media</a></p><script>` +
	`function poll(){fetch('/api/spectate').then(r=>r.json()).then(d=>{` +
	`document.getElementById('s').textContent='Online '+d.players_online+` +
	`' - '+d.rooms.map(r=>r.name+' '+r.players+'/'+r.capacity).join(' - ');` +
	`document.getElementById('board').textContent=` +
	`d.top.scores.map(s=>s.name+' '+s.score).join(' - ')}).catch(()=>{})}` +
	`poll();setInterval(poll,3000)</script></body></html>`

func (s *runtimeState) spectateJSON() []byte {
	snap, uptime := s.snapshotValues()
	b := []byte{'{'}
	b = appendStatusFields(b, snap, uptime)
	b = append(b, `,"top":`...)
	b = s.driftState().appendScoresJSON(b, 10)
	b = append(b, `,"at":`...)
	b = strconv.AppendInt(b, uptime, 10)
	return append(b, '}')
}
