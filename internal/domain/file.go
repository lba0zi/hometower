package domain

import "time"

// MaxRegisteredFileBytes is the small-file limit of the M2 read-only file
// pilot. Larger files are refused at registration and at read time.
const MaxRegisteredFileBytes = 32 * 1024

// RegisteredFile is one owner-registered, read-only ordinary text file of a
// Linux SSH device. Ref is a stable opaque handle that contains no path; the
// local console management API sees Path for operator management, while the
// agent boundary only ever receives Ref, Label and metadata.
type RegisteredFile struct {
	Ref       string    `json:"fileRef"`
	DeviceID  string    `json:"deviceId,omitempty"`
	Label     string    `json:"label"`
	Path      string    `json:"path,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// Clone returns a copy of the registered file.
func (f RegisteredFile) Clone() RegisteredFile { return f }
