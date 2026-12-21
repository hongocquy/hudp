// SpeedGuard pi01 publisher. Only the encrypted envelope is written to disk.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

type Release struct {
	Sequence, Expires int64
	SHA, Source       string
	Data              []byte
}
type Envelope struct{ Payload, Signature []byte }
type Files map[string][]byte

func must(e error) {
	if e != nil {
		log.Fatal(e)
	}
}
func check(v bool, msg string) {
	if !v {
		log.Fatal(msg)
	}
}
func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func encode(v any) []byte    { b, e := json.Marshal(v); must(e); return b }
func read(p string) []byte   { b, e := os.ReadFile(p); must(e); return b }
func secret(n string) []byte {
	b, e := base64.StdEncoding.DecodeString(os.Getenv(n))
	must(e)
	return b
}

const limit = 128 * 1024

var names = []string{"galroot_cert.pem", "hu_cert.pem", "md_cert.pem", "hu_key.pem", "md_key.pem"}

func unpack(b []byte) (Files, error) {
	z, e := gzip.NewReader(bytes.NewReader(b))
	if e != nil {
		return nil, e
	}
	defer z.Close()
	bounded := &io.LimitedReader{R: z, N: limit}
	t := tar.NewReader(bounded)
	f := Files{}
	for {
		h, e := t.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, e
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		n := strings.TrimPrefix(h.Name, "aa-proxy-rs/")
		if h.Name != "aa-proxy-rs/"+n || h.Typeflag != tar.TypeReg || f[n] != nil || h.Size > 32768 {
			return nil, errors.New("bad archive")
		}
		f[n], e = io.ReadAll(t)
		if e != nil {
			return nil, e
		}
	}
	if _, e = io.Copy(io.Discard, bounded); e != nil || bounded.N == 0 || len(f) != len(names) {
		return nil, errors.New("bad bundle")
	}
	for _, n := range names {
		if len(f[n]) == 0 {
			return nil, errors.New("missing " + n)
		}
	}
	return f, nil
}
func cert(b []byte) (*x509.Certificate, error) {
	p, rest := pem.Decode(b)
	if p == nil || p.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("bad PEM")
	}
	return x509.ParseCertificate(p.Bytes)
}
func validate(f Files, now time.Time) (int64, error) {
	root, e := cert(f[names[0]])
	if e != nil {
		return 0, e
	}
	end := root.NotAfter
	for _, role := range []string{"hu", "md"} {
		b := f[role+"_cert.pem"]
		leaf, e := cert(b)
		if e != nil {
			return 0, e
		}
		if _, e = tls.X509KeyPair(b, f[role+"_key.pem"]); e != nil {
			return 0, e
		}
		if e = leaf.CheckSignatureFrom(root); e != nil {
			return 0, e
		}
		if now.Before(leaf.NotBefore) || now.Before(root.NotBefore) {
			return 0, errors.New("not yet valid")
		}
		if leaf.NotAfter.Before(end) {
			end = leaf.NotAfter
		}
	}
	if !now.Before(end) {
		return end.Unix(), errors.New("expired " + end.String())
	}
	return end.Unix(), nil
}

const target = "pi01/certs.json"
const day = 86400

func download(url string) []byte {
	c := http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := c.Get(url)
	must(e)
	defer res.Body.Close()
	check(res.StatusCode == 200, "certificate download failed")
	b, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	must(e)
	check(len(b) <= limit, "oversized bundle")
	return b
}
func inspect(raw []byte, now time.Time, old bool) int64 {
	f, e := unpack(raw)
	must(e)
	root, e := cert(f[names[0]])
	must(e)
	check(digest(root.Raw) == "49e52efc13ad2ed09f204c3b10698bd84bb7105f510558aa14b8119a5c4ad17f", "unexpected CA")
	end, e := validate(f, now)
	// An expired previous release may be replaced, but never renewed.
	if !old || end == 0 {
		must(e)
	}
	return end
}
func publish(now time.Time) {
	link := strings.TrimSpace(string(read("cert_link.md")))
	check(regexp.MustCompile(`^https://skyboo\.net/temp/aa/aa-proxy-rs[0-9]+\.tar\.gz$`).MatchString(link), "Expected one Skyboo HTTPS URL")
	key, e := x509.ParseECPrivateKey(secret("SIGNING_DER"))
	must(e)
	block, e := aes.NewCipher(secret("AES_KEY"))
	must(e)
	a, e := cipher.NewGCM(block)
	must(e)
	var env Envelope
	var prior Release
	must(json.Unmarshal(read(target), &env))
	h := sha256.Sum256(env.Payload)
	check(ecdsa.VerifyASN1(&key.PublicKey, h[:], env.Signature), "previous signature invalid")
	must(json.Unmarshal(env.Payload, &prior))
	n := a.NonceSize()
	check(len(prior.Data) > n, "short ciphertext")
	raw, e := a.Open(nil, prior.Data[:n], prior.Data[n:], nil)
	must(e)
	check(digest(raw) == prior.SHA, "previous hash mismatch")
	oldEnd := inspect(raw, now, true)
	source := digest([]byte(link))
	ts := now.Unix()
	if prior.Source == source && prior.Expires > ts+10*day && oldEnd > ts {
		if oldEnd < ts+7*day {
			fmt.Println("::warning::Update cert_link.md within seven days")
		}
		fmt.Println("Already current")
		return
	}
	if prior.Source != source {
		raw = download(link)
	}
	end := inspect(raw, now, false)
	check(end >= oldEnd, "refusing certificate downgrade")
	check(ts > prior.Sequence, "sequence must increase")
	nonce := make([]byte, n)
	_, e = rand.Read(nonce)
	must(e)
	body := encode(Release{ts, ts + 30*day, digest(raw), source, a.Seal(nonce, nonce, raw, nil)})
	h = sha256.Sum256(body)
	sig, e := ecdsa.SignASN1(rand.Reader, key, h[:])
	must(e)
	check(ecdsa.VerifyASN1(&key.PublicKey, h[:], sig), "signature failure")
	b := encode(Envelope{body, sig})
	check(len(b) <= limit, "oversized envelope")
	must(os.WriteFile(target, b, 0600))
	fmt.Println("Sealed release", ts, "certificate expiry", time.Unix(end, 0).UTC())
}
func main() { publish(time.Now()) }
