package groupomr

import (
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"mpomr/sophomr"
)

type participantState struct {
	sk         *rlwe.SecretKey
	rlkEphemSk *rlwe.SecretKey
	sigsk      *sophomr.PSsk
}
