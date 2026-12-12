package conf

import (
	"fmt"
	"regexp"
)

// LogText закрывает также адреса, которые вложены в ошибки сокетов.
var privateFields = regexp.MustCompile(`(?i)xs2?://[^\s]+|(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[0-9]+|/[0-9]+)?`)

func LogText(format string, args ...any) string {
	return privateFields.ReplaceAllString(fmt.Sprintf(format, args...), "[скрыто]")
}
