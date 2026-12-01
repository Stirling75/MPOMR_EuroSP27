package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"mpomr/groupomr"
)

func main() {
	type row struct {
		Name   string   `json:"name"`
		K      int      `json:"k"`
		LogN   int      `json:"logN"`
		Q      []uint64 `json:"Q"`
		P      []uint64 `json:"P"`
		T      uint64   `json:"T"`
		CmpLQ  int      `json:"compression_level_q"`
		CmpLP  int      `json:"compression_level_p"`
		DimTr  int      `json:"dim_trace"`
	}
	var out []row
	for _, p := range groupomr.Cert40MParameterSets() {
		lit := bgv.ParametersLiteral{LogN: p.BFV.LogN, LogQ: p.BFV.LogQ, LogP: p.BFV.LogP, PlaintextModulus: p.PlainMod}
		params, err := bgv.NewParametersFromLiteral(lit)
		if err != nil {
			fmt.Fprintln(os.Stderr, p.Name, err)
			os.Exit(1)
		}
		out = append(out, row{p.Name, p.PartyNum, params.LogN(), params.Q(), params.P(), params.PlaintextModulus(), p.CompressionLevelQ, p.CompressionLevelP, p.DimTrace})
	}
	b, _ := json.MarshalIndent(out, "", " ")
	fmt.Println(string(b))
}
