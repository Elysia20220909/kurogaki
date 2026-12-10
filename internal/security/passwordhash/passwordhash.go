// Package passwordhash hashes and verifies the admin password (RFC 0007).
//
// New hashes are Argon2id in the PHC string format:
//
//	$argon2id$v=19$m=19456,t=2,p=1$<salt>$<tag>
//
// bcrypt hashes written by earlier releases and by reset-password.sh still
// verify; Verify reports them as needing a rehash so the caller can replace them
// once it holds the password.
//
// The stored value comes from the database, so it is treated as untrusted:
// anything malformed or asking for more work than the caps below is refused
// before any hashing is done.
package passwordhash

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

const (
	// MaxPasswordBytes bounds the input of Hash and Verify. It is far above the
	// 72 bytes a password may be set to, and only keeps a huge request body from
	// being hashed.
	MaxPasswordBytes = 1024

	saltBytes = 16

	// Caps on what a stored value may ask for. They sit above the current
	// parameters so that a later release can raise those and still be rolled back.
	maxMemoryKiB = 64 * 1024
	maxTime      = 8
	maxThreads   = 4
	minSaltBytes = 8
	maxSaltBytes = 64
	minTagBytes  = 16
	maxTagBytes  = 64
	// bcryptMaxCost: cost 14 is about 16 times the work of the cost 10 that
	// earlier releases and reset-password.sh write.
	bcryptMaxCost = 14

	// maxConcurrent bounds the Argon2id calls in flight, and so the memory that
	// unauthenticated logins can claim at once (maxConcurrent × memory).
	maxConcurrent = 4

	// slotWait is how long a call waits for a hashing slot before giving up
	// with ErrBusy. A hash takes tens of milliseconds, so a slot that has not
	// come free in seconds means the server is saturated, and the caller should
	// answer rather than hold the request (RFC 0007).
	slotWait = 3 * time.Second

	bcryptHashBytes = 60

	argon2idPrefix = "$argon2id$"
	bcryptPrefix   = "$2"
)

var (
	// ErrUnusableHash reports a stored value that is malformed, of an unknown
	// scheme, or outside the caps. It never matches any password.
	ErrUnusableHash = errors.New("passwordhash: stored hash is unusable")
	// ErrBusy reports that no hashing slot came free within slotWait, or that
	// the context ended first. Nothing was computed.
	ErrBusy = errors.New("passwordhash: no hashing slot available")
	// ErrPasswordTooLong reports an input over MaxPasswordBytes given to Hash.
	ErrPasswordTooLong = errors.New("passwordhash: password is too long")
)

type params struct {
	memoryKiB uint32
	time      uint32
	threads   uint8
	keyLen    uint32
}

// current is what Hash uses: the first Argon2id configuration of the OWASP
// Password Storage Cheat Sheet (19 MiB, 2 passes, 1 thread). Changing it makes
// every stored hash be rewritten on its owner's next login.
var current = params{memoryKiB: 19 * 1024, time: 2, threads: 1, keyLen: 32}

var slots = make(chan struct{}, maxConcurrent)

func acquire(ctx context.Context) error {
	if ctx.Err() != nil {
		return ErrBusy
	}
	select {
	case slots <- struct{}{}:
		return nil
	default:
	}
	timer := time.NewTimer(slotWait)
	defer timer.Stop()
	select {
	case slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ErrBusy
	case <-timer.C:
		return ErrBusy
	}
}

func release() { <-slots }

// Hash returns the stored form of password under the current parameters, with a
// fresh random salt.
func Hash(ctx context.Context, password string) (string, error) {
	if len(password) > MaxPasswordBytes {
		return "", ErrPasswordTooLong
	}
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("passwordhash: read salt: %w", err)
	}
	if err := acquire(ctx); err != nil {
		return "", err
	}
	defer release()
	return argon2idPHC([]byte(password), salt, current), nil
}

// Verify reports whether password matches stored. needsRehash is set only on a
// match, when stored is not an Argon2id hash under the current parameters.
// err is ErrUnusableHash when stored cannot be used, and ErrBusy when no slot
// came free in time; ok is false in both cases.
func Verify(ctx context.Context, stored, password string) (ok, needsRehash bool, err error) {
	switch {
	case strings.HasPrefix(stored, argon2idPrefix):
		p, salt, tag, parseErr := parseArgon2id(stored)
		if parseErr != nil {
			return false, false, parseErr
		}
		if len(password) > MaxPasswordBytes {
			return false, false, nil
		}
		if err := acquire(ctx); err != nil {
			return false, false, err
		}
		defer release()
		got := argon2.IDKey([]byte(password), salt, p.time, p.memoryKiB, p.threads, p.keyLen)
		if subtle.ConstantTimeCompare(got, tag) != 1 {
			return false, false, nil
		}
		return true, p != current || len(salt) != saltBytes, nil
	case strings.HasPrefix(stored, bcryptPrefix):
		// bcrypt.Cost also checks the version. bcrypt reads the first 60 bytes
		// and ignores a tail (a trailing newline has always logged in), but its
		// own length check lets a 59-byte value through.
		cost, costErr := bcrypt.Cost([]byte(stored))
		if costErr != nil || cost > bcryptMaxCost || len(stored) < bcryptHashBytes {
			return false, false, ErrUnusableHash
		}
		if len(password) > MaxPasswordBytes {
			return false, false, nil
		}
		if err := acquire(ctx); err != nil {
			return false, false, err
		}
		defer release()
		switch compareErr := bcrypt.CompareHashAndPassword([]byte(stored), []byte(password)); {
		case compareErr == nil:
			return true, true, nil
		case errors.Is(compareErr, bcrypt.ErrMismatchedHashAndPassword):
			return false, false, nil
		default:
			return false, false, ErrUnusableHash
		}
	default:
		return false, false, ErrUnusableHash
	}
}

// argon2idPHC computes the hash and encodes it. The salt and the tag are
// standard base64 without padding, as the PHC string format specifies.
func argon2idPHC(password, salt []byte, p params) string {
	tag := argon2.IDKey(password, salt, p.time, p.memoryKiB, p.threads, p.keyLen)
	return encodeArgon2id(p, salt, tag)
}

func encodeArgon2id(p params, salt, tag []byte) string {
	return fmt.Sprintf("%sv=%d$m=%d,t=%d,p=%d$%s$%s", argon2idPrefix, argon2.Version, p.memoryKiB, p.time, p.threads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(tag))
}

// parseArgon2id accepts exactly the form encodeArgon2id writes, within the caps.
// It allocates nothing that depends on the parameters.
func parseArgon2id(stored string) (p params, salt, tag []byte, err error) {
	fail := func() (params, []byte, []byte, error) { return params{}, nil, nil, ErrUnusableHash }
	// "", "argon2id", "v=19", "m=..,t=..,p=..", salt, tag
	fields := strings.Split(stored, "$")
	if len(fields) != 6 || fields[2] != "v="+strconv.Itoa(argon2.Version) {
		return fail()
	}
	costs := strings.Split(fields[3], ",")
	if len(costs) != 3 {
		return fail()
	}
	var values [3]uint64
	for i, name := range []string{"m=", "t=", "p="} {
		digits, found := strings.CutPrefix(costs[i], name)
		if !found {
			return fail()
		}
		if values[i], err = strconv.ParseUint(digits, 10, 32); err != nil {
			return fail()
		}
	}
	memory, passes, threads := values[0], values[1], values[2]
	if threads < 1 || threads > maxThreads || passes < 1 || passes > maxTime ||
		memory < 8*threads || memory > maxMemoryKiB {
		return fail()
	}
	if len(fields[4]) > base64.RawStdEncoding.EncodedLen(maxSaltBytes) ||
		len(fields[5]) > base64.RawStdEncoding.EncodedLen(maxTagBytes) {
		return fail()
	}
	strict := base64.RawStdEncoding.Strict()
	if salt, err = strict.DecodeString(fields[4]); err != nil || len(salt) < minSaltBytes {
		return fail()
	}
	if tag, err = strict.DecodeString(fields[5]); err != nil || len(tag) < minTagBytes {
		return fail()
	}
	p = params{memoryKiB: uint32(memory), time: uint32(passes), threads: uint8(threads), keyLen: uint32(len(tag))}
	// Refuses leading zeros, signs and any other spelling Hash would not write.
	if encodeArgon2id(p, salt, tag) != stored {
		return fail()
	}
	return p, salt, tag, nil
}
