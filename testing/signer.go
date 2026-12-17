// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package testing

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/google/go-tdx-guest/abi"
	"github.com/google/go-tdx-guest/pcs"
	pb "github.com/google/go-tdx-guest/proto/tdx"
	"github.com/google/go-tdx-guest/testing/testdata"
	"google.golang.org/protobuf/proto"
)

const (
	p256CoordSize = 32
	subjectKeyLen = 20

	// Offsets into a raw V4 quote: a 0x30-byte header and a 0x248-byte TD
	// quote body, followed by a 4-byte signed data size and the signed data,
	// which starts with the quote signature and the attestation key.
	quoteV4HeaderEnd       = 0x30
	quoteV4BodyEnd         = 0x278
	quoteV4SignatureStart  = 0x27C
	quoteV4SignatureEnd    = quoteV4SignatureStart + 2*p256CoordSize
	quoteV4AttestKeyEnd    = quoteV4SignatureEnd + 2*p256CoordSize
	quoteV4BodyEncodedSize = quoteV4BodyEnd - quoteV4HeaderEnd
)

// QuoteSigner signs synthetic TDX quotes with an ephemeral ECDSA P-256 PCK
// certificate chain derived from the embedded Intel sample quote. Quotes it
// signs pass verify.TdxQuote and verify.RawTdxQuote when Options.TrustedRoots
// is set to TrustedRoots and GetCollateral is false. QuoteSigner is safe for
// concurrent use.
type QuoteSigner struct {
	rootCert  *x509.Certificate
	attestKey *ecdsa.PrivateKey
	baseQuote *pb.QuoteV4
	// baseRaw is the ABI encoding of baseQuote. Signing copies it and
	// overwrites only the TD quote body and the quote signature.
	baseRaw []byte
}

// NewQuoteSigner creates a QuoteSigner with fresh ephemeral ECDSA P-256 keys.
// It re-signs the sample Intel PCK root, intermediate, and leaf certificates
// while preserving their subjects, CRL distribution points, and SGX extensions,
// and binds a fresh P-256 attestation key into the QE report signed by the
// ephemeral PCK leaf key.
func NewQuoteSigner() (*QuoteSigner, error) {
	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		return nil, fmt.Errorf("parse sample quote: %w", err)
	}
	baseQuote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		return nil, fmt.Errorf("sample quote has type %T, want *pb.QuoteV4", anyQuote)
	}

	signedData := baseQuote.GetSignedData()
	certData := signedData.GetCertificationData()
	qeCertData := certData.GetQeReportCertificationData()
	pckChainData := qeCertData.GetPckCertificateChainData()
	origChain := pckChainData.GetPckCertChain()

	origLeaf, origInter, origRoot, err := parsePCKChainPEM(origChain)
	if err != nil {
		return nil, fmt.Errorf("parse sample PCK chain: %w", err)
	}
	rootCert, leafKey, newChainPEM, err := resignPCKChain(origLeaf, origInter, origRoot)
	if err != nil {
		return nil, fmt.Errorf("re-sign sample PCK chain: %w", err)
	}

	attestKey, err := generateP256Key()
	if err != nil {
		return nil, fmt.Errorf("generate attestation key: %w", err)
	}
	attestPub := encodeP256PublicKey(&attestKey.PublicKey)

	// Bind the attestation key and QE auth data into QE report data per Intel TDX quote verification.
	h := sha256.New()
	h.Write(attestPub)
	h.Write(qeCertData.GetQeAuthData().GetData())
	qeReportData := make([]byte, abi.ReportDataSize)
	copy(qeReportData, h.Sum(nil))
	qeCertData.GetQeReport().ReportData = qeReportData

	rawQEReport, err := abi.EnclaveReportToAbiBytes(qeCertData.GetQeReport())
	if err != nil {
		return nil, fmt.Errorf("encode QE report: %w", err)
	}
	qeReportSig, err := signP256(leafKey, rawQEReport)
	if err != nil {
		return nil, fmt.Errorf("sign QE report: %w", err)
	}

	sizeDelta := int64(len(newChainPEM)) - int64(len(origChain))
	certSize, err := adjustUint32(certData.GetSize(), sizeDelta)
	if err != nil {
		return nil, fmt.Errorf("adjust certification data size: %w", err)
	}
	signedDataSize, err := adjustUint32(baseQuote.GetSignedDataSize(), sizeDelta)
	if err != nil {
		return nil, fmt.Errorf("adjust signed data size: %w", err)
	}

	signedData.Signature = make([]byte, 2*p256CoordSize)
	signedData.EcdsaAttestationKey = attestPub
	qeCertData.QeReportSignature = qeReportSig
	pckChainData.PckCertChain = newChainPEM
	pckChainData.Size = uint32(len(newChainPEM))
	certData.Size = certSize
	baseQuote.SignedDataSize = signedDataSize

	baseRaw, err := abi.QuoteToAbiBytes(baseQuote)
	if err != nil {
		return nil, fmt.Errorf("encode re-signed base quote: %w", err)
	}
	if len(baseRaw) < quoteV4AttestKeyEnd ||
		!bytes.Equal(baseRaw[quoteV4SignatureStart:quoteV4SignatureEnd], signedData.GetSignature()) ||
		!bytes.Equal(baseRaw[quoteV4SignatureEnd:quoteV4AttestKeyEnd], attestPub) {
		return nil, errors.New("re-signed base quote has an unexpected V4 layout")
	}
	return &QuoteSigner{
		rootCert:  rootCert,
		attestKey: attestKey,
		baseQuote: baseQuote,
		baseRaw:   baseRaw,
	}, nil
}

// TrustedRoots returns a new CertPool trusting only this signer's ephemeral
// root CA.
func (s *QuoteSigner) TrustedRoots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(s.rootCert)
	return pool
}

// SignQuoteV4 clones the base QuoteV4, applies mutate to its TDQuoteBody when
// non-nil, and signs the quote header and body with the ephemeral attestation
// key. Callers can use mutate to supply custom RTMRs, ReportData, or other
// body fields. The returned quote shares no memory with the signer.
func (s *QuoteSigner) SignQuoteV4(mutate func(*pb.TDQuoteBody)) (*pb.QuoteV4, error) {
	q := proto.Clone(s.baseQuote).(*pb.QuoteV4)
	if mutate != nil {
		mutate(q.GetTdQuoteBody())
	}
	raw, err := s.signBody(q.GetTdQuoteBody())
	if err != nil {
		return nil, err
	}
	q.GetSignedData().Signature = append([]byte(nil), raw[quoteV4SignatureStart:quoteV4SignatureEnd]...)
	return q, nil
}

// SignQuoteV4Raw is like SignQuoteV4 but returns the signed quote in its raw
// ABI encoding. It encodes only the TD quote body on each call and reuses the
// precomputed encoding of the header, signed data size, attestation key, and
// certification data. The returned slice is freshly allocated on each call.
func (s *QuoteSigner) SignQuoteV4Raw(mutate func(*pb.TDQuoteBody)) ([]byte, error) {
	body := proto.Clone(s.baseQuote.GetTdQuoteBody()).(*pb.TDQuoteBody)
	if mutate != nil {
		mutate(body)
	}
	return s.signBody(body)
}

// signBody returns a copy of the base raw quote with body encoded in place
// and the header and body signed by the attestation key.
func (s *QuoteSigner) signBody(body *pb.TDQuoteBody) ([]byte, error) {
	bodyBytes, err := abi.TdQuoteBodyToAbiBytes(body)
	if err != nil {
		return nil, fmt.Errorf("encode TD quote body: %w", err)
	}
	if len(bodyBytes) != quoteV4BodyEncodedSize {
		return nil, fmt.Errorf("encoded TD quote body is %d bytes, want %d", len(bodyBytes), quoteV4BodyEncodedSize)
	}
	raw := make([]byte, len(s.baseRaw))
	copy(raw, s.baseRaw)
	copy(raw[quoteV4HeaderEnd:quoteV4BodyEnd], bodyBytes)
	sig, err := signP256(s.attestKey, raw[:quoteV4BodyEnd])
	if err != nil {
		return nil, fmt.Errorf("sign quote: %w", err)
	}
	copy(raw[quoteV4SignatureStart:quoteV4SignatureEnd], sig)
	return raw, nil
}

func adjustUint32(base uint32, delta int64) (uint32, error) {
	next := int64(base) + delta
	if next < 0 || next > math.MaxUint32 {
		return 0, fmt.Errorf("size %d + %d = %d out of uint32 range", base, delta, next)
	}
	return uint32(next), nil
}

func parsePCKChainPEM(chainPEM []byte) (leaf, inter, root *x509.Certificate, err error) {
	certs := make([]*x509.Certificate, 0, 3)
	rem := chainPEM
	for len(certs) < 3 {
		var block *pem.Block
		block, rem = pem.Decode(rem)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, nil, nil, fmt.Errorf("expected 3 CERTIFICATE PEM blocks, got %d", len(certs))
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("parse certificate %d: %w", len(certs), err)
		}
		certs = append(certs, cert)
	}
	if len(rem) != 0 && !bytes.Equal(rem, []byte{0x00}) {
		return nil, nil, nil, fmt.Errorf("unexpected %d trailing byte(s) after PCK chain", len(rem))
	}
	return certs[0], certs[1], certs[2], nil
}

func resignPCKChain(origLeaf, origInter, origRoot *x509.Certificate) (rootCert *x509.Certificate, leafKey *ecdsa.PrivateKey, chainPEM []byte, err error) {
	now := time.Now().UTC().Truncate(time.Second)
	// Cover both the sample leaf's original NotBefore (for fixed-date tests) and 10 years ahead.
	notBefore := origLeaf.NotBefore
	if cutoff := now.Add(-24 * time.Hour); cutoff.Before(notBefore) {
		notBefore = cutoff
	}
	notAfter := now.AddDate(10, 0, 0)
	if origLeaf.NotAfter.After(notAfter) {
		notAfter = origLeaf.NotAfter
	}

	rootKey, rootCert, rootDER, err := issueCert(origRoot, nil, nil, true, notBefore, notAfter, nil)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("issue root certificate: %w", err)
	}
	interKey, interCert, interDER, err := issueCert(origInter, rootCert, rootKey, true, notBefore, notAfter, nil)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("issue intermediate certificate: %w", err)
	}
	sgxExt, err := findSGXExtension(origLeaf)
	if err != nil {
		return nil, nil, nil, err
	}
	leafKey, leafCert, leafDER, err := issueCert(origLeaf, interCert, interKey, false, notBefore, notAfter, []pkix.Extension{sgxExt})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("issue leaf certificate: %w", err)
	}
	if _, err := pcs.PckCertificateExtensions(leafCert); err != nil {
		return nil, nil, nil, fmt.Errorf("verify re-signed PCK extensions: %w", err)
	}

	var buf bytes.Buffer
	for _, der := range [][]byte{leafDER, interDER, rootDER} {
		if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return nil, nil, nil, fmt.Errorf("encode PEM certificate: %w", err)
		}
	}
	return rootCert, leafKey, buf.Bytes(), nil
}

// generateP256Key generates an ephemeral ECDSA P-256 private key. It uses
// crypto/ecdh and a PKCS #8 round trip to avoid importing crypto/elliptic.
func generateP256Key() (*ecdsa.PrivateKey, error) {
	ecdhKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate P-256 key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ecdhKey)
	if err != nil {
		return nil, fmt.Errorf("marshal P-256 key: %w", err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse P-256 key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("parsed P-256 key has type %T, want *ecdsa.PrivateKey", parsed)
	}
	return key, nil
}

func issueCert(orig, parent *x509.Certificate, signerKey *ecdsa.PrivateKey, isCA bool, notBefore, notAfter time.Time, extraExts []pkix.Extension) (*ecdsa.PrivateKey, *x509.Certificate, []byte, error) {
	key, err := generateP256Key()
	if err != nil {
		return nil, nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          orig.SerialNumber,
		Subject:               orig.Subject,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              orig.KeyUsage,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		SubjectKeyId:          subjectKeyID(&key.PublicKey),
		CRLDistributionPoints: orig.CRLDistributionPoints,
		ExtraExtensions:       extraExts,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}
	if parent == nil {
		parent = tmpl
		signerKey = key
	} else {
		tmpl.AuthorityKeyId = parent.SubjectKeyId
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signerKey)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	return key, cert, der, nil
}

func findSGXExtension(cert *x509.Certificate) (pkix.Extension, error) {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(pcs.OidSgxExtension) {
			return ext, nil
		}
	}
	return pkix.Extension{}, errors.New("SGX extension not found in sample PCK leaf certificate")
}

func encodeP256PublicKey(pub *ecdsa.PublicKey) []byte {
	out := make([]byte, 2*p256CoordSize)
	pub.X.FillBytes(out[:p256CoordSize])
	pub.Y.FillBytes(out[p256CoordSize:])
	return out
}

func subjectKeyID(pub *ecdsa.PublicKey) []byte {
	sum := sha256.Sum256(encodeP256PublicKey(pub))
	return sum[:subjectKeyLen]
}

func signP256(key *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	digest := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 2*p256CoordSize)
	r.FillBytes(sig[:p256CoordSize])
	s.FillBytes(sig[p256CoordSize:])
	return sig, nil
}
