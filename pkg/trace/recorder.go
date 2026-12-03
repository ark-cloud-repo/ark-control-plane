package trace

import (
	"encoding/json"
	"io"
	"os"
	"sync"
)

type Observation struct {
	Action string         `json:"action,omitempty"`
	Params any            `json:"params,omitempty"`
	State  map[string]any `json:"state,omitempty"`
}

type Recorder struct {
	mu     sync.Mutex
	w      io.Writer
	closer io.Closer
}

func NewRecorder(w io.Writer) *Recorder {
	return &Recorder{w: w}
}

func NewFileRecorder(path string) (*Recorder, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	return &Recorder{w: f, closer: f}, nil
}

func (r *Recorder) Record(obs Observation) error {
	if r == nil || r.w == nil {
		return nil
	}
	line, err := json.Marshal(obs)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err = r.w.Write(line)
	return err
}

func (r *Recorder) Close() error {
	if r == nil || r.closer == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closer.Close()
}
