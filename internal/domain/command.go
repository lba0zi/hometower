package domain

import "regexp"

const CommandPattern = "^[a-z][a-z0-9_-]{0,31}$"

var commandName = regexp.MustCompile(CommandPattern)

func ValidCommandID(s string) bool { return commandName.MatchString(s) }
