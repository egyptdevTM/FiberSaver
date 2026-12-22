//go:build !windows

package winapi

import "github.com/kokonata7000/FiberSaver/internal/core/games"

func DetectGameStatus() games.Status {
	return games.Status{}
}
