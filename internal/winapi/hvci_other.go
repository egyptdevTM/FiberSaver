//go:build !windows

package winapi

func HVCIEnabled(_ Registry) (bool, error) {
	return false, nil
}
