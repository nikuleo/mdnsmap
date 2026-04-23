package banner

import "github.com/nikuleo/mdnsmap/internal/model"

// enrichDeviceInfo: _device-info._tcp carries TXT only (no SRV).
// The generic renderer already handles the TXT; nothing extra to do.
func enrichDeviceInfo(_ *model.Asset) {}
