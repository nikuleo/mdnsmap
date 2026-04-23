package output

import (
	"encoding/json"
	"io"

	"github.com/nikuleo/mdnsmap/internal/model"
)

type jsonEnvelope struct {
	Assets  []*model.Asset `json:"assets"`
	Answers jsonAnswers    `json:"answers"`
}

type jsonAnswers struct {
	PTR []string `json:"PTR"`
}

func JSON(w io.Writer, res *model.ScanResult) error {
	env := jsonEnvelope{Assets: res.Assets, Answers: jsonAnswers{PTR: res.PTRs}}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(env)
}
