package banner

import "github.com/nikuleo/mdnsmap/internal/model"

// enrichQdiscover keeps TXT order exactly as advertised. QNAP devices announce
// accessType, accessPort, model, displayModel, fwVer, fwBuildNum (and more)
// which are surfaced verbatim by the generic renderer as a single comma-joined
// line. No rearrangement needed.
func enrichQdiscover(_ *model.Asset) {}
