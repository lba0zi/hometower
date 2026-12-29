package testssh

import (
	"os"

	"github.com/pkg/sftp"
)

type privateLister struct{ sftp.LstatFileLister }
type privateList struct{ sftp.ListerAt }
type privateInfo struct{ os.FileInfo }

func (f privateInfo) Mode() os.FileMode { return 0600 }

func (l privateList) ListAt(entries []os.FileInfo, offset int64) (int, error) {
	n, err := l.ListerAt.ListAt(entries, offset)
	for i := range n {
		if entries[i].Mode().IsRegular() {
			entries[i] = privateInfo{entries[i]}
		}
	}
	return n, err
}

func (l privateLister) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	rows, err := l.LstatFileLister.Filelist(r)
	if err != nil {
		return nil, err
	}
	return privateList{rows}, nil
}

func (l privateLister) Lstat(r *sftp.Request) (sftp.ListerAt, error) {
	rows, err := l.LstatFileLister.Lstat(r)
	if err != nil {
		return nil, err
	}
	return privateList{rows}, nil
}
