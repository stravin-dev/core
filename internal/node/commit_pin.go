package node

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"stravin.dev/core/internal/storage/ddb"
)

var errCommitOIDRejected = errors.New("node: commit-pinned token forbids requested oid or command")

// filterRefsByCommitOID returns only refs whose target OID matches commitOID.
func filterRefsByCommitOID(refs []ddb.RefState, commitOID string) []ddb.RefState {
	if commitOID == "" {
		return refs
	}
	filtered := make([]ddb.RefState, 0, 1)
	for _, r := range refs {
		if strings.EqualFold(r.OID, commitOID) {
			filtered = append(filtered, r)
		}
	}
	return filtered
}

type v2PinState uint8

const (
	v2PinExpectCommand v2PinState = iota
	v2PinCaps
	v2PinArgs
)

// commitPinFilter is a streaming Git pkt-line validator that enforces CommitOID
// read pinning before forwarding bytes to git-upload-pack stdin.
type commitPinFilter struct {
	commitOID string
	isV2      bool
	dst       io.Writer

	buf     bytes.Buffer
	v2State v2PinState
}

func newCommitPinFilter(commitOID string, isV2 bool, dst io.Writer) *commitPinFilter {
	return &commitPinFilter{
		commitOID: commitOID,
		isV2:      isV2,
		dst:       dst,
		v2State:   v2PinExpectCommand,
	}
}

func (f *commitPinFilter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	_, _ = f.buf.Write(p)

	for {
		raw := f.buf.Bytes()
		if len(raw) < 4 {
			return len(p), nil
		}
		pktLen, err := strconv.ParseInt(string(raw[:4]), 16, 32)
		if err != nil || pktLen < 0 || pktLen == 3 || pktLen > maxPktLineLen {
			return 0, fmt.Errorf("%w: malformed pkt-line length %q", errCommitOIDRejected, string(raw[:4]))
		}
		frameLen := 4
		if pktLen >= 4 {
			frameLen = int(pktLen)
		}
		if len(raw) < frameLen {
			return len(p), nil
		}

		frame := make([]byte, frameLen)
		copy(frame, raw[:frameLen])
		f.buf.Next(frameLen)

		if err := f.validateFrame(int(pktLen), frame); err != nil {
			return 0, err
		}
		if _, err := f.dst.Write(frame); err != nil {
			return 0, err
		}
	}
}

func (f *commitPinFilter) validateFrame(pktLen int, frame []byte) error {
	if !f.isV2 {
		if pktLen < 4 {
			return nil
		}
		line := strings.TrimSuffix(string(frame[4:]), "\n")
		return f.validateWantLine(line)
	}

	switch pktLen {
	case 0:
		f.v2State = v2PinExpectCommand
		return nil
	case 1:
		if f.v2State == v2PinCaps {
			f.v2State = v2PinArgs
		}
		return nil
	case 2:
		return nil
	}

	line := strings.TrimSuffix(string(frame[4:]), "\n")
	switch f.v2State {
	case v2PinExpectCommand:
		if line != "command=fetch" {
			return fmt.Errorf("%w: command %q not allowed", errCommitOIDRejected, line)
		}
		f.v2State = v2PinCaps
		return nil
	case v2PinCaps:
		return nil
	case v2PinArgs:
		if line == "want-ref" || strings.HasPrefix(line, "want-ref ") {
			return fmt.Errorf("%w: want-ref not allowed on commit-pinned fetch", errCommitOIDRejected)
		}
		return f.validateWantLine(line)
	default:
		return errCommitOIDRejected
	}
}

func (f *commitPinFilter) validateWantLine(line string) error {
	rest, ok := strings.CutPrefix(line, "want ")
	if !ok {
		return nil
	}
	if beforeNUL, _, hasNUL := strings.Cut(rest, "\x00"); hasNUL {
		rest = beforeNUL
	}
	oid := rest
	if beforeSpace, _, hasSpace := strings.Cut(rest, " "); hasSpace {
		oid = beforeSpace
	}
	if !strings.EqualFold(oid, f.commitOID) {
		return fmt.Errorf("%w: requested %s, pinned to %s", errCommitOIDRejected, oid, f.commitOID)
	}
	return nil
}
