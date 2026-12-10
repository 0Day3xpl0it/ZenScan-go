package signatures

import "testing"

func TestFind(t *testing.T) {
	for banner, want := range map[string]Match{
		"SSH-2.0-OpenSSH_9.6\r\n":                           {"ssh", "OpenSSH", "9.6"},
		"220 (vsFTPd 3.0.3)\r\n":                            {"ftp", "vsftpd", "3.0.3"},
		"HTTP/1.1 200 OK\r\nServer: nginx/1.2.3\r\n":        {"http", "nginx", "1.2.3"},
		"HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n": {"http", "Microsoft IIS httpd", "10.0"},
		"+PONG\r\n":                          {"redis", "Redis key-value store", ""},
		"RFB 003.008\n":                      {"vnc", "VNC", "protocol 003.008"},
		"J\x00\x00\x00\x0a8.0.36\x00rest":    {"mysql", "MySQL", "8.0.36"},
		"\xc3\x00\x00\x00\x0a5.7.1\x00":      {"mysql", "MySQL", "5.7.1"},
		"S\n":                                {"postgresql", "PostgreSQL DB", ""},
		"HTTP/1.0 200\r\nServer: a\xffb\r\n": {"http", "a�b", ""},
	} {
		got, ok := Find([]byte(banner))
		if !ok || got != want {
			t.Errorf("Find(%q) = %v %v, want %v", banner, got, ok, want)
		}
	}
}

func TestNoMatch(t *testing.T) {
	for _, banner := range []string{"nothing here", "", "S\n\n", "SN"} {
		if got, ok := Find([]byte(banner)); ok {
			t.Errorf("Find(%q) = %v, want no match", banner, got)
		}
	}
}
