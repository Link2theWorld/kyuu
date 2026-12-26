package core

import (
	"regexp"
	"strconv"
	"strings"
)

// SocketUser is a program that has a connection open.
type SocketUser struct {
	Name    string
	PID, FD int
}

var socketUser = regexp.MustCompile(`^(.*)",pid=(\d+),fd=(\d+)`)

// SocketUsers reads the programs from a line of ss, such as users:(("nginx",pid=1,fd=3),("nginx",pid=2,fd=3)). Whoever
// starts a program chooses its name. The 15 characters of one are enough for `",pid=1,fd=0`, but not for the `),("` that
// comes before the next program as well, so what counts is the last number before that.
func SocketUsers(line string) []SocketUser {
	_, column, _ := strings.Cut(line, `users:(("`)
	var users []SocketUser
	for _, entry := range strings.Split(column, `),("`) {
		if m := socketUser.FindStringSubmatch(entry); m != nil {
			pid, _ := strconv.Atoi(m[2])
			fd, _ := strconv.Atoi(m[3])
			users = append(users, SocketUser{m[1], pid, fd})
		}
	}
	return users
}
