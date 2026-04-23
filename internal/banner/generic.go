package banner

import "github.com/nikuleo/mdnsmap/internal/model"

// enrichGeneric is a no-op. TXT parsing already happened in state.Merge;
// generic services just surface whatever TXT keys were advertised.
func enrichGeneric(_ *model.Asset) {}
