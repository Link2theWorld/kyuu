package target

import "testing"

// The answer of a port names its service. The number of the port alone is a guess.
func TestServiceOfAnOpenPort(t *testing.T) {
	for name, tc := range map[string]struct {
		o       portObservation
		label   string
		version string
		guess   bool
	}{
		"ssh":                       {portObservation{port: 2200, banner: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"}, "ssh", "9.6", false},
		"web server":                {portObservation{port: 443, httpStatus: 200, httpServer: "nginx/1.24.0"}, "https", "1.24.0", false},
		"panel behind a web server": {portObservation{port: 9443, httpStatus: 200, httpServer: "nginx/1.24.0", httpPowered: "Grafana"}, "http", "1.24.0", false},
		"service that says so":      {portObservation{port: 8080, httpStatus: 200, httpServer: "Jenkins/2.440"}, "jenkins", "2.440", false},
		"port of a database":        {portObservation{port: 6379}, "redis", "", true},
		"port many programs use":    {portObservation{port: 8080, httpStatus: 200}, "http", "", false},
		"unknown":                   {portObservation{port: 23456}, "tcp-unknown", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			_, guess, label, version := tc.o.service()
			if label != tc.label || version != tc.version || guess != tc.guess {
				t.Errorf("%s %q, guess %v", label, version, guess)
			}
		})
	}
}
