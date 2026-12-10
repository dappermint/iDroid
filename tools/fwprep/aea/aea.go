// Package aea is pkg/aea of github.com/blacktop/ipsw v3.1.758 (MIT, LICENSE here), cut to
// what fwprep uses: the archive key from Apple's key server, decryption to a file and a
// random-access reader.
package aea

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

type fcsResponse struct {
	EncRequest string `json:"enc-request,omitempty"`
	WrappedKey string `json:"wrapped-key,omitempty"`
}

type PrivateKey []byte

func (k PrivateKey) UnmarshalBinaryPrivateKey() ([]byte, error) {
	block, _ := pem.Decode(k)
	if block == nil {
		return nil, fmt.Errorf("failed to decode p8 key")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse p8 key: %v", err)
	}
	pkey, ok := parsedKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key must be of type ecdsa.PrivateKey")
	}
	return pkey.D.Bytes(), nil
}

type Metadata map[string][]byte

var (
	fcsDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		return d.DialContext(ctx, network, addr)
	}
	fcsRetryDelay = 500 * time.Millisecond
)

func fetchFCSKey(keyURL string) ([]byte, error) {
	// Try the system default (dual-stack) first, then fall back to IPv4 when a broken
	// IPv6 path resets the connection after TCP connect (which Go's Happy Eyeballs does
	// not fall back from), and finally retry dual-stack for IPv6-only networks.
	networks := []string{"tcp", "tcp4", "tcp"}
	var lastErr error
	for i, network := range networks {
		if i == len(networks)-1 && fcsRetryDelay > 0 {
			time.Sleep(fcsRetryDelay)
		}
		var tr *http.Transport
		if dt, ok := http.DefaultTransport.(*http.Transport); ok {
			tr = dt.Clone()
		} else {
			tr = &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				TLSHandshakeTimeout: 10 * time.Second,
			}
		}
		tr.ResponseHeaderTimeout = 15 * time.Second
		netName := network
		tr.DialContext = func(ctx context.Context, _, addr string) (net.Conn, error) {
			return fcsDialContext(ctx, netName, addr)
		}
		client := &http.Client{
			Transport: tr,
			Timeout:   30 * time.Second,
		}
		resp, err := client.Get(keyURL)
		if err != nil {
			tr.CloseIdleConnections()
			lastErr = fmt.Errorf("failed to connect to fcs-key URL: %w", err)
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		tr.CloseIdleConnections()
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("failed to connect to fcs-key URL: %s", resp.Status)
			if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
				continue
			}
			return nil, lastErr
		}
		if readErr != nil {
			lastErr = fmt.Errorf("failed to read fcs-key URL: %w", readErr)
			continue
		}
		return body, nil
	}
	return nil, lastErr
}

// GetPrivateKey fetches the archive's private key from the URL its metadata names (Apple's
// key server), or takes `data` (a PEM key) when given.
func (md Metadata) GetPrivateKey(data []byte) (map[string]PrivateKey, error) {
	out := make(map[string]PrivateKey)
	if len(data) > 0 {
		out["com.apple.wkms.fcs-key-url"] = PrivateKey(data)
		return out, nil
	}
	privKeyURL, ok := md["com.apple.wkms.fcs-key-url"]
	if !ok {
		return nil, fmt.Errorf("fcs-key-url key NOT found")
	}
	privKey, err := fetchFCSKey(string(privKeyURL))
	if err != nil {
		return nil, err
	}
	out[string(privKeyURL)] = PrivateKey(privKey)
	return out, nil
}

func (md Metadata) DecryptFCS(pemData []byte) ([]byte, error) {
	ddata, ok := md["com.apple.wkms.fcs-response"]
	if !ok {
		return nil, fmt.Errorf("no 'com.apple.wkms.fcs-response' found in AEA metadata")
	}
	var fcsResp fcsResponse
	if err := json.Unmarshal(ddata, &fcsResp); err != nil {
		return nil, err
	}
	encRequestData, err := base64.StdEncoding.WithPadding(base64.StdPadding).DecodeString(fcsResp.EncRequest)
	if err != nil {
		return nil, err
	}
	wrappedKeyData, err := base64.StdEncoding.WithPadding(base64.StdPadding).DecodeString(fcsResp.WrappedKey)
	if err != nil {
		return nil, err
	}

	pkmap, err := md.GetPrivateKey(pemData)
	if err != nil {
		return nil, err
	}
	var privKey []byte
	for _, pk := range pkmap {
		privKey, err = pk.UnmarshalBinaryPrivateKey()
		if err != nil {
			return nil, err
		}
	}

	// TODO: write my own HPKE implementation
	if len(privKey) > 32 {
		return nil, fmt.Errorf("private key must be 32 bytes")
	} else if len(privKey) < 32 {
		delta := 32 - len(privKey)
		// prepend zeros to make 32 bytes
		privKey = append(bytes.Repeat([]byte{0}, delta), privKey...)
	}

	kemID := hpke.DHKEM(ecdh.P256())
	kdfID := hpke.HKDFSHA256()
	aeadID := hpke.AES256GCM()

	privateKey, err := kemID.NewPrivateKey(privKey)
	if err != nil {
		return nil, err
	}
	recv, err := hpke.NewRecipient(encRequestData, privateKey, kdfID, aeadID, nil)
	if err != nil {
		return nil, err
	}
	return recv.Open(nil, wrappedKeyData)
}

// SymmetricKey resolves the archive key from metadata: an embedded key if
// present, otherwise the HPKE-wrapped FCS key.
func (md Metadata) SymmetricKey(pemData []byte) ([]byte, error) {
	if encKey, ok := md["encryption_key"]; ok {
		key, err := hex.DecodeString(string(encKey))
		if err != nil {
			return nil, fmt.Errorf("failed to decode hex sym key: %w", err)
		}
		return key, nil
	}
	key, err := md.DecryptFCS(pemData)
	if err != nil {
		return nil, fmt.Errorf("failed to HPKE decrypt fcs-key: %w", err)
	}
	return key, nil
}

func Info(in string) (Metadata, error) {
	f, err := os.Open(in)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return ReadMetadata(f, info.Size())
}

// ReadMetadata reads bounded AEA metadata without reading the encrypted payload.
func ReadMetadata(source io.ReaderAt, size int64) (Metadata, error) {
	// Structured metadata is small. Opaque auth data can be larger and is
	// streamed by decryption when an explicit symmetric key is provided.
	const maxMetadataSize = 16 << 20
	f := io.NewSectionReader(source, 0, size)

	var hdr Header
	if err := binary.Read(f, binary.LittleEndian, &hdr); err != nil {
		return nil, err
	}

	if string(hdr.Magic[:]) != "AEA1" {
		return nil, fmt.Errorf("invalid AEA header: found '%s' expected 'AEA1'", string(hdr.Magic[:]))
	}

	if hdr.AuthDataLength > maxMetadataSize {
		return nil, fmt.Errorf("AEA metadata exceeds %d bytes", maxMetadataSize)
	}
	if int64(hdr.AuthDataLength) > size-int64(binary.Size(hdr)) {
		return nil, fmt.Errorf("truncated AEA metadata: %w", io.ErrUnexpectedEOF)
	}
	metadata := make(Metadata)
	mdr := io.NewSectionReader(f, int64(binary.Size(hdr)), int64(hdr.AuthDataLength))

	// parse key-value pairs
	for remaining := hdr.AuthDataLength; remaining > 0; {
		if remaining < 4 {
			return nil, fmt.Errorf("truncated AEA metadata length: %w", io.ErrUnexpectedEOF)
		}
		var length uint32
		if err := binary.Read(mdr, binary.LittleEndian, &length); err != nil {
			return nil, err
		}
		remaining -= 4
		if length < 5 || length-4 > remaining {
			return nil, fmt.Errorf("invalid AEA metadata entry length %d", length)
		}
		keyval := make([]byte, length-4)
		if _, err := io.ReadFull(mdr, keyval); err != nil {
			return nil, err
		}
		remaining -= length - 4
		k, v, found := bytes.Cut(keyval, []byte{0x00})
		if !found {
			return nil, fmt.Errorf("invalid AEA metadata entry: missing key separator")
		}
		metadata[string(k)] = v
	}

	return metadata, nil
}
