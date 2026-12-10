// Package strictjson decodes exactly one JSON value and rejects unknown fields,
// the decoding contract for every controller-supplied document.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

var (
	ErrTrailing = errors.New("unexpected content after JSON value")
	ErrTooLarge = errors.New("JSON document too large")
)

// Unmarshal decodes data into v.
func Unmarshal(data []byte, v any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(v); err != nil {
		return err
	}
	if decoder.Decode(new(json.RawMessage)) != io.EOF {
		return ErrTrailing
	}
	return nil
}

// Decode reads at most limit bytes from r and decodes them into v.
func Decode(r io.Reader, limit int64, v any) error {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > limit {
		return ErrTooLarge
	}
	return Unmarshal(data, v)
}
