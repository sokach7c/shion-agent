package geodata

import (
	"bufio"
	"encoding/binary"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"
)

// Validate the DAT wire format without materializing millions of protobuf objects.
// Xray uses entry=1, category=1, records=2; an HTML error page must never replace it.
func categories(path, kind string, digest io.Writer) (map[string]bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxBytes {
		return nil, failure("invalid_data")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var src io.Reader = io.LimitReader(file, maxBytes+1)
	if digest != nil {
		src = io.TeeReader(src, digest)
	}
	reader := bufio.NewReaderSize(src, 64<<10)
	categories := map[string]bool{}
	// Reuse the largest category buffer instead of loading the whole DAT.
	var buffer []byte
	for {
		tag, err := binary.ReadUvarint(reader)
		if err == io.EOF {
			break
		}
		if err != nil || tag != protowire.EncodeTag(1, protowire.BytesType) {
			return nil, failure("invalid_data")
		}
		size, err := binary.ReadUvarint(reader)
		if err != nil || size > uint64(info.Size()) {
			return nil, failure("invalid_data")
		}
		if cap(buffer) < int(size) {
			buffer = make([]byte, size)
		}
		entry := buffer[:size]
		if _, err := io.ReadFull(reader, entry); err != nil {
			return nil, failure("invalid_data")
		}
		code := ""
		for len(entry) > 0 {
			field, typ, n := protowire.ConsumeTag(entry)
			if n < 0 || field <= 0 {
				return nil, failure("invalid_data")
			}
			entry = entry[n:]
			if field == 1 || field == 2 {
				if typ != protowire.BytesType {
					return nil, failure("invalid_data")
				}
				value, n := protowire.ConsumeBytes(entry)
				if n < 0 {
					return nil, failure("invalid_data")
				}
				entry = entry[n:]
				if field == 1 {
					code = string(value)
					if len(code) == 0 || len(code) > 200 {
						return nil, failure("invalid_data")
					}
					for _, c := range code {
						if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '!') {
							return nil, failure("invalid_data")
						}
					}
				} else if err := validateRecord(value, kind); err != nil {
					return nil, err
				}
			} else {
				n := protowire.ConsumeFieldValue(field, typ, entry)
				if n < 0 {
					return nil, failure("invalid_data")
				}
				entry = entry[n:]
			}
		}
		if code == "" || categories[strings.ToUpper(code)] {
			return nil, failure("invalid_data")
		}
		categories[strings.ToUpper(code)] = true
		if len(categories) > 20000 {
			return nil, failure("invalid_data")
		}
	}
	if len(categories) == 0 {
		return nil, failure("invalid_data")
	}
	return categories, nil
}
func validateRecord(data []byte, kind string) error {
	var value []byte
	var number uint64
	for len(data) > 0 {
		field, typ, n := protowire.ConsumeTag(data)
		if n < 0 || field <= 0 {
			return failure("invalid_data")
		}
		data = data[n:]
		bytesField, varintField := protowire.Number(1), protowire.Number(2)
		if kind == "geosite" {
			bytesField, varintField = 2, 1
		}
		if field == bytesField {
			if typ != protowire.BytesType {
				return failure("invalid_data")
			}
			value, n = protowire.ConsumeBytes(data)
		} else if field == varintField {
			if typ != protowire.VarintType {
				return failure("invalid_data")
			}
			number, n = protowire.ConsumeVarint(data)
		} else {
			n = protowire.ConsumeFieldValue(field, typ, data)
		}
		if n < 0 {
			return failure("invalid_data")
		}
		data = data[n:]
	}
	if kind == "geoip" {
		if (len(value) != 4 && len(value) != 16) || number > uint64(len(value)*8) {
			return failure("invalid_data")
		}
	} else if number > 3 || len(value) == 0 || !utf8.Valid(value) {
		return failure("invalid_data")
	}
	return nil
}
