package gateway

const (
	DAVEVersion1 = 1

	OpIdentify                   = 0
	OpSelectProtocolAck          = 4
	OpClientsConnect             = 11
	OpClientDisconnect           = 13
	OpPrepareTransition          = 21
	OpExecuteTransition          = 22
	OpReadyForTransition         = 23
	OpPrepareEpoch               = 24
	OpExternalSenderPackage      = 25
	OpKeyPackage                 = 26
	OpProposals                  = 27
	OpCommitWelcome              = 28
	OpAnnounceCommitTransition   = 29
	OpWelcome                    = 30
	OpInvalidCommitWelcome       = 31
)

const (
	MLSCiphersuiteDHKEM_P256_AES128GCM_SHA256_P256 uint16 = 2
	MLSCredentialBasic                            uint16 = 1
)

type Identify struct {
	MaxDaveVersion int `json:"max_dave_protocol_version"`
}

type SelectProtocolAck struct {
	DaveVersion int `json:"dave_protocol_version"`
}

type ClientsConnect struct {
	UserIDs []string `json:"user_ids"`
}

type ClientDisconnect struct {
	UserID string `json:"user_id"`
}

type PrepareTransition struct {
	ProtocolVersion int    `json:"protocol_version"`
	TransitionID    uint16 `json:"transition_id"`
}

type ExecuteTransition struct {
	TransitionID uint16 `json:"transition_id"`
}

type ReadyForTransition struct {
	TransitionID uint16 `json:"transition_id"`
}

type PrepareEpoch struct {
	ProtocolVersion int    `json:"protocol_version"`
	Epoch         uint64 `json:"epoch"`
}

type InvalidCommitWelcome struct {
	TransitionID uint16 `json:"transition_id"`
}
