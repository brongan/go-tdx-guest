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

package testing_test

import (
	"bytes"
	"crypto/x509"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-tdx-guest/abi"
	"github.com/google/go-tdx-guest/pcs"
	pb "github.com/google/go-tdx-guest/proto/tdx"
	tdxtest "github.com/google/go-tdx-guest/testing"
	"github.com/google/go-tdx-guest/testing/testdata"
	"github.com/google/go-tdx-guest/validate"
	"github.com/google/go-tdx-guest/verify"
	"google.golang.org/protobuf/testing/protocmp"
)

// Offsets into a raw V4 quote used to tamper with signed bytes.
const (
	rawBodyStart      = 0x30
	rawRtmr0Start     = rawBodyStart + 0x148
	rawReportDataEnd  = 0x278
	rawSignatureStart = 0x27C
)

var historical = time.Date(2023, time.July, 1, 1, 0, 0, 0, time.UTC)

func newSigner(t *testing.T) *tdxtest.QuoteSigner {
	t.Helper()
	signer, err := tdxtest.NewQuoteSigner()
	if err != nil {
		t.Fatalf("NewQuoteSigner() failed: %v", err)
	}
	return signer
}

func verifyOpts(signer *tdxtest.QuoteSigner) *verify.Options {
	return &verify.Options{GetCollateral: false, TrustedRoots: signer.TrustedRoots()}
}

func customRtmrs() [][]byte {
	return [][]byte{
		bytes.Repeat([]byte{0x10}, abi.RtmrSize),
		bytes.Repeat([]byte{0x20}, abi.RtmrSize),
		bytes.Repeat([]byte{0x30}, abi.RtmrSize),
		bytes.Repeat([]byte{0x40}, abi.RtmrSize),
	}
}

func setBody(rtmrs [][]byte, reportData []byte) func(*pb.TDQuoteBody) {
	return func(body *pb.TDQuoteBody) {
		body.Rtmrs = rtmrs
		body.ReportData = reportData
	}
}

func validateOpts(rtmrs [][]byte, reportData []byte) *validate.Options {
	return &validate.Options{
		TdQuoteBodyOptions: validate.TdQuoteBodyOptions{
			Rtmrs:                   rtmrs,
			ReportData:              reportData,
			EnableTdDebugCheck:      true,
			EnableTdMigratableCheck: true,
		},
	}
}

func TestQuoteSignerVerifyAndValidate(t *testing.T) {
	signer := newSigner(t)
	rtmrs := customRtmrs()
	reportData := bytes.Repeat([]byte{0xab}, abi.ReportDataSize)

	quote, err := signer.SignQuoteV4(setBody(rtmrs, reportData))
	if err != nil {
		t.Fatalf("SignQuoteV4() failed: %v", err)
	}

	if err := verify.TdxQuote(quote, verifyOpts(signer)); err != nil {
		t.Fatalf("verify.TdxQuote() failed on signed quote: %v", err)
	}
	opts := verifyOpts(signer)
	opts.Now = &verify.TimeSet{PckCertChain: historical}
	if err := verify.TdxQuote(quote, opts); err != nil {
		t.Fatalf("verify.TdxQuote() failed at %v: %v", historical, err)
	}

	raw, err := abi.QuoteToAbiBytes(quote)
	if err != nil {
		t.Fatalf("abi.QuoteToAbiBytes() failed: %v", err)
	}
	if err := verify.RawTdxQuote(raw, verifyOpts(signer)); err != nil {
		t.Fatalf("verify.RawTdxQuote() failed on signed quote: %v", err)
	}
	if err := validate.TdxQuote(quote, validateOpts(rtmrs, reportData)); err != nil {
		t.Fatalf("validate.TdxQuote() failed on signed quote: %v", err)
	}
}

func TestQuoteSignerRawVerifyAndValidate(t *testing.T) {
	signer := newSigner(t)
	tests := []struct {
		name       string
		rtmrs      [][]byte
		reportData []byte
	}{
		{
			name:       "zeroed ReportData",
			rtmrs:      customRtmrs(),
			reportData: make([]byte, abi.ReportDataSize),
		},
		{
			name:       "custom ReportData",
			rtmrs:      customRtmrs(),
			reportData: bytes.Repeat([]byte{0xab}, abi.ReportDataSize),
		},
		{
			name: "zeroed RTMRs",
			rtmrs: [][]byte{
				make([]byte, abi.RtmrSize),
				make([]byte, abi.RtmrSize),
				make([]byte, abi.RtmrSize),
				make([]byte, abi.RtmrSize),
			},
			reportData: make([]byte, abi.ReportDataSize),
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			raw, err := signer.SignQuoteV4Raw(setBody(tc.rtmrs, tc.reportData))
			if err != nil {
				t.Fatalf("SignQuoteV4Raw() failed: %v", err)
			}

			if err := verify.RawTdxQuote(raw, verifyOpts(signer)); err != nil {
				t.Fatalf("verify.RawTdxQuote() failed: %v", err)
			}
			opts := verifyOpts(signer)
			opts.Now = &verify.TimeSet{PckCertChain: historical}
			if err := verify.RawTdxQuote(raw, opts); err != nil {
				t.Fatalf("verify.RawTdxQuote() failed at %v: %v", historical, err)
			}
			if err := validate.RawTdxQuote(raw, validateOpts(tc.rtmrs, tc.reportData)); err != nil {
				t.Fatalf("validate.RawTdxQuote() failed: %v", err)
			}
			if got := raw[rawReportDataEnd-abi.ReportDataSize : rawReportDataEnd]; !bytes.Equal(got, tc.reportData) {
				t.Errorf("raw ReportData = %x, want %x", got, tc.reportData)
			}

			anyQuote, err := abi.QuoteToProto(raw)
			if err != nil {
				t.Fatalf("abi.QuoteToProto() failed: %v", err)
			}
			quote, ok := anyQuote.(*pb.QuoteV4)
			if !ok {
				t.Fatalf("abi.QuoteToProto() returned %T, want *pb.QuoteV4", anyQuote)
			}
			if diff := cmp.Diff(tc.rtmrs, quote.GetTdQuoteBody().GetRtmrs()); diff != "" {
				t.Errorf("round-tripped RTMRs mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.reportData, quote.GetTdQuoteBody().GetReportData()); diff != "" {
				t.Errorf("round-tripped ReportData mismatch (-want +got):\n%s", diff)
			}
			if err := verify.TdxQuote(quote, verifyOpts(signer)); err != nil {
				t.Errorf("verify.TdxQuote() failed on round-tripped quote: %v", err)
			}
			reencoded, err := abi.QuoteToAbiBytes(quote)
			if err != nil {
				t.Fatalf("abi.QuoteToAbiBytes() failed: %v", err)
			}
			if !bytes.Equal(reencoded, raw) {
				t.Error("abi.QuoteToAbiBytes(abi.QuoteToProto(raw)) != raw")
			}
		})
	}
}

func TestQuoteSignerRawMatchesProto(t *testing.T) {
	signer := newSigner(t)
	mutate := setBody(customRtmrs(), bytes.Repeat([]byte{0x5a}, abi.ReportDataSize))
	quote, err := signer.SignQuoteV4(mutate)
	if err != nil {
		t.Fatalf("SignQuoteV4() failed: %v", err)
	}
	raw, err := signer.SignQuoteV4Raw(mutate)
	if err != nil {
		t.Fatalf("SignQuoteV4Raw() failed: %v", err)
	}
	fromRaw, err := abi.QuoteToProto(raw)
	if err != nil {
		t.Fatalf("abi.QuoteToProto() failed: %v", err)
	}
	// ECDSA signatures are randomized, so compare everything but the signature.
	ignoreSig := protocmp.IgnoreFields(&pb.Ecdsa256BitQuoteV4AuthData{}, "signature")
	if diff := cmp.Diff(quote, fromRaw, protocmp.Transform(), ignoreSig); diff != "" {
		t.Errorf("SignQuoteV4Raw() and SignQuoteV4() differ beyond the signature (-proto +raw):\n%s", diff)
	}
}

func TestQuoteSignerPreservesSGXExtensions(t *testing.T) {
	signer := newSigner(t)

	origQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatalf("abi.QuoteToProto() failed: %v", err)
	}
	origChain, err := verify.ExtractChainFromQuote(origQuote)
	if err != nil {
		t.Fatalf("verify.ExtractChainFromQuote(orig) failed: %v", err)
	}
	wantExts, err := pcs.PckCertificateExtensions(origChain.PCKCertificate)
	if err != nil {
		t.Fatalf("pcs.PckCertificateExtensions(orig) failed: %v", err)
	}

	raw, err := signer.SignQuoteV4Raw(nil)
	if err != nil {
		t.Fatalf("SignQuoteV4Raw(nil) failed: %v", err)
	}
	signedQuote, err := abi.QuoteToProto(raw)
	if err != nil {
		t.Fatalf("abi.QuoteToProto(signed) failed: %v", err)
	}
	signedChain, err := verify.ExtractChainFromQuote(signedQuote)
	if err != nil {
		t.Fatalf("verify.ExtractChainFromQuote(signed) failed: %v", err)
	}
	gotExts, err := pcs.PckCertificateExtensions(signedChain.PCKCertificate)
	if err != nil {
		t.Fatalf("pcs.PckCertificateExtensions(signed) failed: %v", err)
	}

	if diff := cmp.Diff(wantExts, gotExts); diff != "" {
		t.Errorf("SGX extensions mismatch (-want +got):\n%s", diff)
	}
	for _, c := range []struct {
		name      string
		got, orig *x509.Certificate
	}{
		{"leaf", signedChain.PCKCertificate, origChain.PCKCertificate},
		{"intermediate", signedChain.IntermediateCertificate, origChain.IntermediateCertificate},
		{"root", signedChain.RootCertificate, origChain.RootCertificate},
	} {
		if got, want := c.got.Subject.String(), c.orig.Subject.String(); got != want {
			t.Errorf("%s subject = %q, want %q", c.name, got, want)
		}
		if bytes.Equal(c.got.Raw, c.orig.Raw) {
			t.Errorf("%s certificate was not re-signed", c.name)
		}
	}

	// The root in the signed chain must be the one TrustedRoots trusts.
	if _, err := signedChain.RootCertificate.Verify(x509.VerifyOptions{
		Roots:       signer.TrustedRoots(),
		CurrentTime: time.Now(),
	}); err != nil {
		t.Errorf("signed chain root is not trusted by TrustedRoots(): %v", err)
	}
	if _, err := origChain.RootCertificate.Verify(x509.VerifyOptions{
		Roots:       signer.TrustedRoots(),
		CurrentTime: historical,
	}); err == nil {
		t.Error("TrustedRoots() unexpectedly trusts the sample Intel root")
	}
}

func TestQuoteSignerIsolatesCalls(t *testing.T) {
	signer := newSigner(t)
	custom := bytes.Repeat([]byte{0xcd}, abi.ReportDataSize)
	first, err := signer.SignQuoteV4(func(body *pb.TDQuoteBody) {
		body.ReportData = custom
	})
	if err != nil {
		t.Fatalf("SignQuoteV4(custom) failed: %v", err)
	}
	first.GetTdQuoteBody().GetRtmrs()[0][0] ^= 0xff
	first.GetSignedData().GetEcdsaAttestationKey()[0] ^= 0xff
	first.GetSignedData().GetCertificationData().GetQeReportCertificationData().GetPckCertificateChainData().GetPckCertChain()[0] ^= 0xff

	second, err := signer.SignQuoteV4(nil)
	if err != nil {
		t.Fatalf("SignQuoteV4(nil) failed: %v", err)
	}
	if bytes.Equal(second.GetTdQuoteBody().GetReportData(), custom) {
		t.Error("SignQuoteV4(nil) leaked ReportData from a prior SignQuoteV4 mutation")
	}
	if err := verify.TdxQuote(second, verifyOpts(signer)); err != nil {
		t.Fatalf("verify.TdxQuote(second) failed after mutating first quote: %v", err)
	}
	raw, err := signer.SignQuoteV4Raw(nil)
	if err != nil {
		t.Fatalf("SignQuoteV4Raw(nil) failed: %v", err)
	}
	if err := verify.RawTdxQuote(raw, verifyOpts(signer)); err != nil {
		t.Fatalf("verify.RawTdxQuote() failed after mutating a SignQuoteV4 result: %v", err)
	}
}

func TestQuoteSignerRawIsolatesCalls(t *testing.T) {
	signer := newSigner(t)

	// Slices passed through mutate must not be retained by the signer.
	reportData := bytes.Repeat([]byte{0xcd}, abi.ReportDataSize)
	rtmrs := customRtmrs()
	first, err := signer.SignQuoteV4Raw(setBody(rtmrs, reportData))
	if err != nil {
		t.Fatalf("SignQuoteV4Raw(custom) failed: %v", err)
	}
	firstCopy := append([]byte(nil), first...)
	reportData[0] ^= 0xff
	rtmrs[0][0] ^= 0xff
	if !bytes.Equal(first, firstCopy) {
		t.Error("mutating inputs after SignQuoteV4Raw() changed its output")
	}

	// Mutating the body in place must not leak into later calls.
	if _, err := signer.SignQuoteV4Raw(func(body *pb.TDQuoteBody) {
		body.GetReportData()[0] ^= 0xff
		body.GetRtmrs()[0][0] ^= 0xff
		body.GetMrTd()[0] ^= 0xff
	}); err != nil {
		t.Fatalf("SignQuoteV4Raw(in-place) failed: %v", err)
	}

	// Scribbling over every byte of an output must not affect later outputs.
	for i := range first {
		first[i] ^= 0xff
	}
	second, err := signer.SignQuoteV4Raw(nil)
	if err != nil {
		t.Fatalf("SignQuoteV4Raw(nil) failed: %v", err)
	}
	third, err := signer.SignQuoteV4Raw(nil)
	if err != nil {
		t.Fatalf("SignQuoteV4Raw(nil) failed: %v", err)
	}
	if &second[0] == &third[0] {
		t.Error("SignQuoteV4Raw() returned aliased slices across calls")
	}
	if !bytes.Equal(second[:rawSignatureStart], third[:rawSignatureStart]) {
		t.Error("SignQuoteV4Raw(nil) header or body differs between calls")
	}
	if !bytes.Equal(second[rawSignatureStart+64:], third[rawSignatureStart+64:]) {
		t.Error("SignQuoteV4Raw(nil) signed data beyond the signature differs between calls")
	}
	for i := range third {
		third[i] = 0
	}
	if err := verify.RawTdxQuote(second, verifyOpts(signer)); err != nil {
		t.Fatalf("verify.RawTdxQuote(second) failed after mutating other outputs: %v", err)
	}

	base, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatalf("abi.QuoteToProto() failed: %v", err)
	}
	baseBody, err := abi.TdQuoteBodyToAbiBytes(base.(*pb.QuoteV4).GetTdQuoteBody())
	if err != nil {
		t.Fatalf("abi.TdQuoteBodyToAbiBytes() failed: %v", err)
	}
	if !bytes.Equal(second[rawBodyStart:rawReportDataEnd], baseBody) {
		t.Error("SignQuoteV4Raw(nil) body differs from the sample quote body")
	}
}

func TestQuoteSignerRejectsWrongRootAndTampering(t *testing.T) {
	signer := newSigner(t)
	quote, err := signer.SignQuoteV4(nil)
	if err != nil {
		t.Fatalf("SignQuoteV4(nil) failed: %v", err)
	}

	// Default Intel root must reject quotes signed by the ephemeral chain.
	if err := verify.TdxQuote(quote, &verify.Options{GetCollateral: false}); err == nil {
		t.Error("verify.TdxQuote() unexpectedly accepted ephemeral quote under default Intel root")
	}
	// Another signer's roots must reject it too.
	if err := verify.TdxQuote(quote, verifyOpts(newSigner(t))); err == nil {
		t.Error("verify.TdxQuote() unexpectedly accepted quote under another signer's root")
	}

	// Mutating the body after signing must break signature verification.
	quote.GetTdQuoteBody().GetRtmrs()[0][0] ^= 0xff
	if err := verify.TdxQuote(quote, verifyOpts(signer)); err == nil {
		t.Error("verify.TdxQuote() unexpectedly accepted quote tampered after signing")
	}
}

func TestQuoteSignerRawRejectsWrongRootAndTampering(t *testing.T) {
	signer := newSigner(t)
	raw, err := signer.SignQuoteV4Raw(nil)
	if err != nil {
		t.Fatalf("SignQuoteV4Raw(nil) failed: %v", err)
	}
	if err := verify.RawTdxQuote(raw, &verify.Options{GetCollateral: false}); err == nil {
		t.Error("verify.RawTdxQuote() unexpectedly accepted ephemeral quote under default Intel root")
	}
	if err := verify.RawTdxQuote(raw, verifyOpts(newSigner(t))); err == nil {
		t.Error("verify.RawTdxQuote() unexpectedly accepted quote under another signer's root")
	}

	tests := []struct {
		name   string
		offset int
	}{
		{name: "header", offset: 0x08},
		{name: "RTMR0", offset: rawRtmr0Start},
		{name: "ReportData", offset: rawReportDataEnd - 1},
		{name: "signature", offset: rawSignatureStart},
		{name: "attestation key", offset: rawSignatureStart + 64},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			tampered := append([]byte(nil), raw...)
			tampered[tc.offset] ^= 0xff
			if err := verify.RawTdxQuote(tampered, verifyOpts(signer)); err == nil {
				t.Errorf("verify.RawTdxQuote() unexpectedly accepted quote with tampered %s", tc.name)
			}
		})
	}
	if err := verify.RawTdxQuote(raw, verifyOpts(signer)); err != nil {
		t.Errorf("verify.RawTdxQuote() failed on untampered quote: %v", err)
	}
}

func TestQuoteSignerRejectsInvalidMutation(t *testing.T) {
	signer := newSigner(t)
	tests := []struct {
		name   string
		mutate func(*pb.TDQuoteBody)
	}{
		{
			name: "short RTMR slice",
			mutate: func(body *pb.TDQuoteBody) {
				body.Rtmrs = [][]byte{bytes.Repeat([]byte{0x01}, abi.RtmrSize)}
			},
		},
		{
			name: "short RTMR",
			mutate: func(body *pb.TDQuoteBody) {
				body.GetRtmrs()[3] = []byte{0x01}
			},
		},
		{
			name: "short ReportData",
			mutate: func(body *pb.TDQuoteBody) {
				body.ReportData = []byte{0x01}
			},
		},
		{
			name: "long ReportData",
			mutate: func(body *pb.TDQuoteBody) {
				body.ReportData = make([]byte, abi.ReportDataSize+1)
			},
		},
		{
			name: "nil ReportData",
			mutate: func(body *pb.TDQuoteBody) {
				body.ReportData = nil
			},
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			if _, err := signer.SignQuoteV4(tc.mutate); err == nil {
				t.Errorf("SignQuoteV4() unexpectedly accepted %s", tc.name)
			}
			if raw, err := signer.SignQuoteV4Raw(tc.mutate); err == nil {
				t.Errorf("SignQuoteV4Raw() unexpectedly accepted %s", tc.name)
			} else if raw != nil {
				t.Errorf("SignQuoteV4Raw() returned %d bytes with error %v", len(raw), err)
			}
		})
	}
	// Failed calls must not affect subsequent ones.
	raw, err := signer.SignQuoteV4Raw(nil)
	if err != nil {
		t.Fatalf("SignQuoteV4Raw(nil) failed after invalid mutations: %v", err)
	}
	if err := verify.RawTdxQuote(raw, verifyOpts(signer)); err != nil {
		t.Errorf("verify.RawTdxQuote() failed after invalid mutations: %v", err)
	}
}

func TestQuoteSignerConcurrent(t *testing.T) {
	signer := newSigner(t)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		i := byte(i)
		wg.Add(2)
		go func() {
			defer wg.Done()
			q, err := signer.SignQuoteV4(func(body *pb.TDQuoteBody) {
				body.ReportData = bytes.Repeat([]byte{i}, abi.ReportDataSize)
			})
			if err != nil {
				t.Errorf("SignQuoteV4(%d) failed: %v", i, err)
				return
			}
			if err := verify.TdxQuote(q, verifyOpts(signer)); err != nil {
				t.Errorf("verify.TdxQuote(%d) failed: %v", i, err)
			}
		}()
		go func() {
			defer wg.Done()
			rtmrs := customRtmrs()
			rtmrs[3][0] = i
			reportData := bytes.Repeat([]byte{i}, abi.ReportDataSize)
			raw, err := signer.SignQuoteV4Raw(setBody(rtmrs, reportData))
			if err != nil {
				t.Errorf("SignQuoteV4Raw(%d) failed: %v", i, err)
				return
			}
			if err := verify.RawTdxQuote(raw, verifyOpts(signer)); err != nil {
				t.Errorf("verify.RawTdxQuote(%d) failed: %v", i, err)
			}
			if err := validate.RawTdxQuote(raw, validateOpts(rtmrs, reportData)); err != nil {
				t.Errorf("validate.RawTdxQuote(%d) failed: %v", i, err)
			}
		}()
	}
	wg.Wait()
}
