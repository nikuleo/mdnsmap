package banner

import "github.com/nikuleo/mdnsmap/internal/model"

// enrichSMB: v1 keeps passive TXT only. Active SMB Negotiate is a known
// extension point; deliberately out of scope until requested.
func enrichSMB(_ *model.Asset) {}
