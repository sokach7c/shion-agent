// Command sign generates Ed25519 keys, signs files, and verifies release manifests.
// Only the standard library is used; signing secrets are read from the environment.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

const releaseDomain = "shion-agent-release\n"
const maxBinarySize = 256 * 1024 * 1024

type envelope struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}
type artifact struct {
	Key    string `json:"key"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}
type manifest struct {
	Version     string              `json:"version"`
	PublishedAt time.Time           `json:"published_at"`
	Files       map[string]artifact `json:"files"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	generate := flag.Bool("generate-key", false, "生成 Base64 公私钥并打印到控制台")
	verify := flag.String("verify-release", "", "校验发布清单并打印版本，不读取私钥")
	publicKey := flag.String("public-key-file", "", "用于发布验签的可信 Base64 公钥文件")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "usage: sign --generate-key | <file>... | --verify-release <manifest> --public-key-file <key>")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *verify != "" {
		if *generate || flag.NArg() != 0 || *publicKey == "" {
			return errors.New("验签需指定 --public-key-file，不接受其他操作参数")
		}
		version, err := verifyRelease(*verify, *publicKey)
		if err != nil {
			return err
		}
		fmt.Println(version)
		return nil
	}
	if *publicKey != "" {
		return errors.New("--public-key-file 必须与 --verify-release 一起使用")
	}
	if *generate {
		if flag.NArg() != 0 {
			return errors.New("--generate-key 不接受文件参数")
		}
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return fmt.Errorf("生成密钥失败: %w", err)
		}
		fmt.Printf("Public key (Base64): %s\nPrivate key (Base64): %s\n", base64.StdEncoding.EncodeToString(public), base64.StdEncoding.EncodeToString(private))
		return nil
	}
	if flag.NArg() == 0 {
		flag.Usage()
		return errors.New("请选择密钥生成、文件签名或发布验签操作")
	}
	private, err := signingKey(os.Getenv("AGENT_UPDATE_PRIVATE_KEY"))
	if err != nil {
		return err
	}
	for _, file := range flag.Args() {
		data, err := readBounded(file, maxBinarySize)
		if err != nil {
			return fmt.Errorf("读取待签文件失败: %w", err)
		}
		if err := os.WriteFile(file+".sig", ed25519.Sign(private, data), 0644); err != nil {
			return fmt.Errorf("写入签名失败: %w", err)
		}
		fmt.Printf("signed %s -> %s.sig\n", file, file)
	}
	return nil
}
func signingKey(encoded string) (ed25519.PrivateKey, error) {
	if encoded == "" {
		return nil, errors.New("AGENT_UPDATE_PRIVATE_KEY 未设置")
	}
	key, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, errors.New("私钥 Base64 格式非法")
	}
	if len(key) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(key), nil
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("私钥必须为 32 字节 seed 或 64 字节 Ed25519 私钥")
	}
	derived := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
	if !bytes.Equal(derived, key) {
		return nil, errors.New("Ed25519 私钥中的公钥与 seed 不一致")
	}
	return ed25519.PrivateKey(key), nil
}
func readBounded(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("文件超过大小限制")
	}
	return data, nil
}
func verifyRelease(path, keyPath string) (string, error) {
	raw, err := readBounded(path, 32768)
	if err != nil {
		return "", fmt.Errorf("读取发布清单失败: %w", err)
	}
	var signed envelope
	if json.Unmarshal(raw, &signed) != nil || len(signed.Payload) > 24000 || len(signed.Signature) > 128 {
		return "", errors.New("发布清单信封格式或大小非法")
	}
	encodedKey, err := readBounded(keyPath, 4096)
	if err != nil {
		return "", fmt.Errorf("读取可信公钥失败: %w", err)
	}
	public, keyErr := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(encodedKey)))
	payload, payloadErr := base64.StdEncoding.Strict().DecodeString(signed.Payload)
	signature, sigErr := base64.StdEncoding.Strict().DecodeString(signed.Signature)
	if keyErr != nil || len(public) != ed25519.PublicKeySize || payloadErr != nil || sigErr != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(public), append([]byte(releaseDomain), payload...), signature) {
		return "", errors.New("发布清单签名无效或可信公钥非法")
	}
	var release manifest
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&release); err != nil {
		return "", errors.New("已签清单结构非法")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return "", errors.New("已签清单含多余 JSON 数据")
	}
	if !validVersion(release.Version) || release.PublishedAt.IsZero() || len(release.Files) != 2 {
		return "", errors.New("已签清单需包含稳定版本、发布时间及两种架构")
	}
	for _, arch := range []string{"amd64", "arm64"} {
		file, ok := release.Files[arch]
		digest, err := hex.DecodeString(file.SHA256)
		if !ok || err != nil || len(digest) != sha256.Size || strings.ToLower(file.SHA256) != file.SHA256 || file.Size < 64 || file.Size > maxBinarySize || file.Key != fmt.Sprintf("releases/%s/shion-agent-linux-%s-%s", release.Version, arch, release.Version) {
			return "", errors.New("已签清单的产物路径、摘要或大小非法")
		}
	}
	return release.Version, nil
}
func validVersion(version string) bool {
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		n, err := strconv.ParseUint(part, 10, 32)
		if err != nil || strconv.FormatUint(n, 10) != part {
			return false
		}
	}
	return true
}
