package banner

import "github.com/nikuleo/mdnsmap/internal/model"

// enrichWorkstation: the MAC is already parsed into Asset.MAC at aggregation
// time by ParseLabelMAC. Nothing else to do here.
func enrichWorkstation(_ *model.Asset) {}
