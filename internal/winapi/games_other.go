//go:build !windows

package winapi

import "github.com/egyptdevTM/FiberSaver/internal/core/games"

func DetectGameStatus() games.Status {
	return games.Status{}
}
