//go:build !unix

package render

import "io/fs"

func fileUID(fs.FileInfo) (int, bool) { return 0, false }
