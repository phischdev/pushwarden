package store

// migrationEnglish: before 0.2 some stored values were German. Running ceremonies are dropped, they live for minutes only
// and their digest covers the old words. SQLite cannot change a column default, so claims is rebuilt.
const migrationEnglish = `
DELETE FROM ceremonies;
CREATE TABLE claims_new (
	request_id TEXT PRIMARY KEY,
	at         INTEGER NOT NULL,
	status     TEXT NOT NULL DEFAULT 'unclear',
	log_id     INTEGER
) STRICT;
INSERT INTO claims_new (request_id, at, status, log_id)
	SELECT request_id, at, CASE status WHEN 'gesendet' THEN 'sent' WHEN 'erledigt' THEN 'done' ELSE 'unclear' END, log_id FROM claims;
DROP TABLE claims;
ALTER TABLE claims_new RENAME TO claims;
UPDATE log SET level = substr(level, 1, length(level) - 5) || 'always' WHERE level LIKE 'r|%|immer';
UPDATE log SET result = CASE result
	WHEN 'freigegeben' THEN 'approved'
	WHEN 'freigegeben, Antwort unvollständig' THEN 'approved, answer incomplete'
	WHEN 'mitfreigegeben' THEN 'approved along'
	WHEN 'wird freigegeben' THEN 'approving'
	WHEN 'unklar' THEN 'unclear'
	WHEN 'unklar, Warden wurde beim Freigeben unterbrochen' THEN 'unclear, Warden was interrupted while approving'
	WHEN 'abgelehnt' THEN 'denied'
	WHEN 'abgelehnt und gesperrt' THEN 'denied and blocked'
	WHEN 'mitgesperrt' THEN 'blocked along'
	WHEN 'Ablehnung unklar' THEN 'denial unclear'
	WHEN 'abgelehnt durch Notfall-Aus' THEN 'denied by emergency stop'
	WHEN 'Notfall-Aus' THEN 'emergency stop'
	WHEN 'Notfall-Aus, nicht alles abgelehnt oder widerrufen' THEN 'emergency stop, not everything denied or revoked'
	WHEN 'verspätete Zeitfreigabe bei Notfall-Aus widerrufen' THEN 'late timed approval revoked during emergency stop'
	WHEN 'Notfall-Aus aufgehoben' THEN 'emergency stop lifted'
	WHEN 'schon erledigt' THEN 'already done'
	WHEN 'Anfrage geändert' THEN 'request changed'
	WHEN 'gesperrt durch Notfall-Aus' THEN 'blocked by emergency stop'
	WHEN 'Stufe nicht erlaubt' THEN 'level not allowed'
	WHEN 'Passkey-Prüfung ungültig' THEN 'passkey check invalid'
	WHEN 'fehlgeschlagen' THEN 'failed'
	ELSE result END;
`
