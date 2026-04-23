package output

import (
	"io"

	"github.com/nikuleo/mdnsmap/internal/model"
	"gopkg.in/yaml.v3"
)

type yamlEnvelope struct {
	Assets  []*model.Asset `yaml:"assets"`
	Answers yamlAnswers    `yaml:"answers"`
}

type yamlAnswers struct {
	PTR []string `yaml:"PTR"`
}

func YAML(w io.Writer, res *model.ScanResult) error {
	env := yamlEnvelope{Assets: res.Assets, Answers: yamlAnswers{PTR: res.PTRs}}
	enc := yaml.NewEncoder(w)
	enc.SetIndent(2)
	if err := enc.Encode(env); err != nil {
		return err
	}
	return enc.Close()
}
