package collectors_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/collectors"
	"github.com/Link2theWorld/kyuu/internal/core"
)

const (
	busyboxNetstat = `Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name    
tcp        0      0 0.0.0.0:5432            0.0.0.0:*               LISTEN      -
tcp        0      0 127.0.0.11:41347        0.0.0.0:*               LISTEN      -
tcp        0      0 :::5432                 :::*                    LISTEN      -
tcp        0      0 :::22                   :::*                    LISTEN      -
tcp        0      0 ::ffff:127.100.100.100:50000 :::*                    LISTEN      7/nc
udp        0      0 127.0.0.11:54597        0.0.0.0:*                           -
`
	netToolsNetstat = `Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name    
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      812/sshd            
tcp        0      0 127.0.0.1:5432          0.0.0.0:*               LISTEN      920/postgres        
tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      77/nginx: master pro
tcp        0      0 0.0.0.0:11434           0.0.0.0:*               LISTEN      -                   
tcp6       0      0 :::22                   :::*                    LISTEN      812/sshd            
tcp6       0      0 ::1:6379                :::*                    LISTEN      1288/redis-server 1 
udp        0      0 0.0.0.0:68              0.0.0.0:*                           640/dhclient        
udp6       0      0 fe80::1:546             :::*                                640/dhclient        
`
	// The same sockets as netToolsNetstat.
	netToolsAsSS = `Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
tcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*     users:(("sshd",pid=812,fd=3))
tcp   LISTEN 0      244        127.0.0.1:5432       0.0.0.0:*     users:(("postgres",pid=920,fd=5))
tcp   LISTEN 0      511          0.0.0.0:80         0.0.0.0:*     users:(("nginx",pid=77,fd=6))
tcp   LISTEN 0      4096         0.0.0.0:11434      0.0.0.0:*
tcp   LISTEN 0      128             [::]:22            [::]:*     users:(("sshd",pid=812,fd=4))
tcp   LISTEN 0      511            [::1]:6379          [::]:*     users:(("redis-server",pid=1288,fd=7))
udp   UNCONN 0      0            0.0.0.0:68         0.0.0.0:*     users:(("dhclient",pid=640,fd=6))
udp   UNCONN 0      0          [fe80::1]:546           [::]:*     users:(("dhclient",pid=640,fd=7))
`
	netstatAll = `Active Internet connections (servers and established)
Proto Recv-Q Send-Q Local Address           Foreign Address         State      
tcp        0      0 0.0.0.0:5432            0.0.0.0:*               LISTEN     
tcp        0     36 192.0.2.10:22           198.51.100.7:51514      ESTABLISHED
tcp6       0      0 192.0.2.10:443          198.51.100.8:40022      TIME_WAIT  
udp        0      0 192.0.2.10:40321        198.51.100.53:53        ESTABLISHED
udp        0      0 0.0.0.0:68              0.0.0.0:*                          
raw6       0      0 :::58                   :::*                    7          
Active UNIX domain sockets (servers and established)
Proto RefCnt Flags       Type       State         I-Node   Path
unix  2      [ ACC ]     STREAM     LISTENING     394794   /run/postgresql/.s.PGSQL.5432
unix  3      [ ]         STREAM     CONNECTED     18231    
`
	netstatNoListeners = `Active Internet connections (servers and established)
Proto Recv-Q Send-Q Local Address           Foreign Address         State      
tcp        0      0 192.0.2.10:40022        198.51.100.7:443        ESTABLISHED
`
)

func TestParseListeningSocketsNetstat(t *testing.T) {
	for name, tc := range map[string]struct {
		raw  string
		want []collectors.SocketEntry
	}{
		"busybox -tulnp": {busyboxNetstat, []collectors.SocketEntry{
			{Proto: "tcp", BindAddress: "0.0.0.0", Port: 5432, Service: "postgresql", ServiceGuess: true},
			{Proto: "tcp", BindAddress: "127.0.0.11", Port: 41347},
			{Proto: "tcp", BindAddress: "::", Port: 5432, Service: "postgresql", ServiceGuess: true},
			{Proto: "tcp", BindAddress: "::", Port: 22, Service: "ssh", ServiceGuess: true},
			{Proto: "tcp", BindAddress: "::ffff:127.100.100.100", Port: 50000, Process: "nc", PID: 7},
			{Proto: "udp", BindAddress: "127.0.0.11", Port: 54597},
		}},
		"net-tools -tulnp": {netToolsNetstat, []collectors.SocketEntry{
			{Proto: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", PID: 812, Service: "ssh"},
			{Proto: "tcp", BindAddress: "127.0.0.1", Port: 5432, Process: "postgres", PID: 920, Service: "postgresql"},
			{Proto: "tcp", BindAddress: "0.0.0.0", Port: 80, Process: "nginx", PID: 77, Service: "nginx"},
			{Proto: "tcp", BindAddress: "0.0.0.0", Port: 11434, Service: "ollama", ServiceGuess: true},
			{Proto: "tcp", BindAddress: "::", Port: 22, Process: "sshd", PID: 812, Service: "ssh"},
			{Proto: "tcp", BindAddress: "::1", Port: 6379, Process: "redis-server", PID: 1288, Service: "redis"},
			{Proto: "udp", BindAddress: "0.0.0.0", Port: 68, Process: "dhclient", PID: 640},
			{Proto: "udp", BindAddress: "fe80::1", Port: 546, Process: "dhclient", PID: 640},
		}},
		"-an": {netstatAll, []collectors.SocketEntry{
			{Proto: "tcp", BindAddress: "0.0.0.0", Port: 5432, Service: "postgresql", ServiceGuess: true},
			{Proto: "udp", BindAddress: "0.0.0.0", Port: 68},
		}},
	} {
		if got := collectors.ParseListeningSockets(tc.raw); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, tc.want)
		}
	}
	if ss := collectors.ParseListeningSockets(netToolsAsSS); !reflect.DeepEqual(ss, collectors.ParseListeningSockets(netToolsNetstat)) {
		t.Errorf("ss gives %+v", ss)
	}
}

// host.meta records that the sockets are missing when the section is there but shows none of them.
func TestSocketsUncollected(t *testing.T) {
	const ssHeader = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
	for name, tc := range map[string]struct {
		section string
		want    bool
	}{
		"section absent":        {"", false},
		"neither tool":          {"===KYUU_SECTION:listening_sockets===\n", true},
		"unreadable rows":       {"===KYUU_SECTION:listening_sockets===\nProto Recv-Q Send-Q Local Address Foreign Address (state)\ntcp4 0 0 *.5432 *.* LISTEN\n", true},
		"unknown output":        {"===KYUU_SECTION:listening_sockets===\nnetstat: no support for `AF INET' on this system.\n", true},
		"ss without sockets":    {"===KYUU_SECTION:listening_sockets===\n" + ssHeader, false},
		"only established rows": {"===KYUU_SECTION:listening_sockets===\n" + netstatNoListeners, false},
		"netstat":               {"===KYUU_SECTION:listening_sockets===\n" + busyboxNetstat, false},
	} {
		facts, err := collectors.ParseCollectorOutput("ssh", core.TargetConfig{ID: "web-1"}, "===KYUU_META===\nhost=web-1\nos_id=alpine\n"+tc.section+"===KYUU_END===\n")
		if err != nil {
			t.Fatal(err)
		}
		if got := core.SocketsUncollected(facts[0]); got != tc.want {
			t.Errorf("%s: uncollected = %v, want %v", name, got, tc.want)
		}
	}
}

func TestLocalSnapshotSocketsUncollected(t *testing.T) {
	for name, tc := range map[string]struct {
		file string
		want bool
	}{
		"no file":    {"", false},
		"netstat":    {busyboxNetstat, false},
		"unreadable": {"tcp4 0 0 *.5432 *.* LISTEN\n", true},
	} {
		root := t.TempDir()
		if tc.file != "" {
			if err := os.MkdirAll(filepath.Join(root, "network"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "network", "listening_sockets.txt"), []byte(tc.file), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		facts, err := collectors.NewLocalCollector().Collect(context.Background(), core.TargetConfig{ID: "snap", Type: core.TargetTypeLocal, LocalRoot: root})
		if err != nil {
			t.Fatal(err)
		}
		if got := core.SocketsUncollected(facts[0]); got != tc.want {
			t.Errorf("%s: uncollected = %v, want %v", name, got, tc.want)
		}
	}
}
