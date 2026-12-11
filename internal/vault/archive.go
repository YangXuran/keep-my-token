package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"os"

	"golang.org/x/crypto/argon2"
)

const (
	archiveHeader  = "KPT-ARCHIVE\x01"
	maxArchiveSize = 64 << 20
)

// SealArchive encrypts a portable archive using an independent passphrase.
func SealArchive(payload, passphrase []byte) ([]byte, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	gcm, err := archiveCipher(passphrase, salt)
	if err != nil {
		return nil, err
	}
	header := append([]byte(archiveHeader), salt...)
	if len(header)+len(payload)+gcm.Overhead() > maxArchiveSize {
		return nil, errors.New("archive exceeds 64 MiB")
	}
	return gcm.Seal(header, nil, payload, header), nil
}

// ReadArchive authenticates a supported archive before handing plaintext to the caller.
func ReadArchive(path string, passphrase []byte) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxArchiveSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxArchiveSize {
		return nil, errors.New("archive exceeds 64 MiB")
	}
	headerSize := len(archiveHeader) + saltLen
	if len(data) < headerSize || !bytes.HasPrefix(data, []byte(archiveHeader)) {
		return nil, errors.New("invalid or unsupported kpt archive")
	}
	gcm, err := archiveCipher(passphrase, data[len(archiveHeader):headerSize])
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nil, data[headerSize:], data[:headerSize])
	if err != nil {
		return nil, errors.New("cannot decrypt archive: incorrect passphrase or damaged archive")
	}
	return plaintext, nil
}

func archiveCipher(passphrase, salt []byte) (cipher.AEAD, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("archive passphrase cannot be empty")
	}
	// These parameters are fixed for archive version 1.
	key := argon2.IDKey(passphrase, salt, 3, 64*1024, 4, 32)
	defer ZeroBytes(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
