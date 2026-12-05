package executor

import "bytes"

const saasSecondarySeparator = "\n# OpsView sealed secondary ingress follows\n"

// A single atomic rename changes the configuration of all authorities for
// a publication, even if a second worker reloads Nginx after a sudden exit.
// The canonical digest covers the same bytes as before alias registration.
func saasCombineIngress(primary, aliases []byte) ([]byte, error) {
	marker := []byte(saasSecondarySeparator)
	if len(primary) == 0 || bytes.Contains(primary, marker) || bytes.Contains(aliases, marker) {
		return nil, errSaaSConflict
	}
	if len(aliases) == 0 {
		return primary, nil
	}
	if len(primary)+len(marker)+len(aliases) > 16<<20 {
		return nil, errSaaSConflict
	}
	b := make([]byte, 0, len(primary)+len(marker)+len(aliases))
	b = append(b, primary...)
	b = append(b, marker...)
	return append(b, aliases...), nil
}

func saasSplitIngress(raw []byte) (primary, aliases []byte, err error) {
	marker := []byte(saasSecondarySeparator)
	primary, aliases, found := bytes.Cut(raw, marker)
	if len(primary) == 0 || found && (len(aliases) == 0 || bytes.Contains(aliases, marker)) {
		return nil, nil, errSaaSConflict
	}
	return primary, aliases, nil
}
