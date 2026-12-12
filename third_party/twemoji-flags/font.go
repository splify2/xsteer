// Package flags содержит оригинальный шрифт Twemoji Country Flags от TalkJS.
// Графика Twemoji © Twitter, Inc. и другие авторы, CC BY 4.0. См. LICENSE.md.
package flags

import _ "embed"

//go:embed TwemojiCountryFlags.woff2
var WOFF2 []byte
