package domain

// CallResult is the outcome of one tool call, in both the demo engine and the
// M2 local inspection mode. The MCP adapter serializes it verbatim, so the
// shape is part of the wire contract.
type CallResult struct {
	SampledAtUnixMS int64             `json:"sampledAtUnixMs,omitempty"`
	Cached          bool              `json:"cached,omitempty"`
	OK              bool              `json:"ok"`
	Action          Action            `json:"action"`
	Client          ClientID          `json:"client"`
	ResultCode      ResultCode        `json:"resultCode"`
	Decision        AuditDecision     `json:"decision"`
	Outcome         OperationOutcome  `json:"outcome,omitempty"`
	Failure         *OperationFailure `json:"failure,omitempty"`
	RequestID       string            `json:"requestId,omitempty"`
	Message         string            `json:"message,omitempty"`
	Data            map[string]any    `json:"data,omitempty"`
	Approval        *Approval         `json:"approval,omitempty"`
	// AuditWritten reports whether the audit record of this call could be
	// stored. It is false only when the audit sink refused the write, which is
	// exactly the situation in which a call is refused up front.
	AuditWritten bool `json:"auditWritten,omitempty"`
}
