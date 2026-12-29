package domain

const (
	ActionFileUpload  Action = "file_upload"
	ActionFileDelete  Action = "file_delete"
	ActionFileRestore Action = "file_restore"
)

// These grants authorize an ephemeral proposal. They never authorize a
// direct SSH call or allow the client to approve a file operation.
func (a Action) FileProposal() bool {
	return a == ActionFileUpload || a == ActionFileDelete || a == ActionFileRestore
}
