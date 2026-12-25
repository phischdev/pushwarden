package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigDefaults(t *testing.T) {
	c, err := loadConfig(testEnv(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.listen != "127.0.0.1:8798" || c.airlockURL != "http://127.0.0.1:4113" || c.vapidSubject != "https://warden.example.test" || c.decide.CallGrants {
		t.Fatalf("%+v", c)
	}
}

func TestConfigErrors(t *testing.T) {
	_, err := loadConfig(func(string) string { return "" })
	if err == nil {
		t.Fatal("accepted an empty environment")
	}
	for _, n := range []string{"WARDEN_DB", "WARDEN_ORIGIN", "WARDEN_RP_ID", "WARDEN_AIRLOCK_SECRET"} {
		if !strings.Contains(err.Error(), n+" ") {
			t.Errorf("%s not named: %v", n, err)
		}
	}
	for _, over := range []map[string]string{
		{"WARDEN_ORIGIN": "http://warden.example.test"}, {"WARDEN_ORIGIN": "https://warden.example.test/"},
		{"WARDEN_ORIGIN": "http://localhost/"}, {"WARDEN_ORIGIN": "http://Localhost:8798"}, {"WARDEN_ORIGIN": "http://127.0.0.1:8798"},
		{"WARDEN_ORIGIN": "http://evil.localhost:8798"}, {"WARDEN_ORIGIN": "http://localhost:80"}, {"WARDEN_ORIGIN": "http://u:p:8798"},
		{"WARDEN_ORIGIN": "https://u:" + secret + "@warden.example.test"},
		{"WARDEN_ORIGIN": "https://192.0.2.10", "WARDEN_RP_ID": "192.0.2.10"}, {"WARDEN_ORIGIN": "https://[2001:db8::1]", "WARDEN_RP_ID": "2001:db8::1"},
		{"WARDEN_RP_ID": "evil.example"}, {"WARDEN_RP_ID": "arden.example.test"}, {"WARDEN_LISTEN": "8798"},
		{"WARDEN_AIRLOCK_URL": "http://u:" + secret + "@127.0.0.1:4113"}, {"WARDEN_AIRLOCK_URL": "ftp://x"},
		{"WARDEN_AIRLOCK_SECRET_FILE": "/x"}, {"WARDEN_AIRLOCK_SECRET": " \n"}, {"WARDEN_AIRLOCK_SECRET": secret + "\n" + secret},
		{"WARDEN_AIRLOCK_SECRET": "", "WARDEN_AIRLOCK_SECRET_FILE": "/does/not/exist"},
		{"WARDEN_VAPID_SUBJECT": "someone@example.com"}, {"WARDEN_CALL_GRANTS": "yes"}, {"WARDEN_HOOK_TOKEN": secret + "\n"}, {"WARDEN_HARMLESS_FILE": "/does/not/exist"},
	} {
		_, err := loadConfig(testEnv(t, over))
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("%v: %v", over, err)
		}
	}
}

func TestSecretFromFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "s")
	os.WriteFile(f, []byte(secret+"\n"), 0o600)
	c, err := loadConfig(testEnv(t, map[string]string{"WARDEN_AIRLOCK_SECRET": "", "WARDEN_AIRLOCK_SECRET_FILE": f}))
	if err != nil || c.airlockSecret != secret {
		t.Fatal(err)
	}
}

func TestLocalhostOrigin(t *testing.T) {
	for _, o := range []string{"http://localhost:8798", "http://localhost"} {
		c, err := loadConfig(testEnv(t, map[string]string{"WARDEN_ORIGIN": o, "WARDEN_RP_ID": "localhost"}))
		if err != nil || c.rpID != "localhost" || c.vapidSubject != "mailto:warden@localhost" {
			t.Errorf("%s: %+v %v", o, c, err)
		}
	}
}
