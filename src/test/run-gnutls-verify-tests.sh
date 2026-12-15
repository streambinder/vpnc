#!/bin/sh
# Regression tests for GnuTLS certificate chain verification.
#
# Exercises crypto_verify_chain() through the test-crypto binary with
# certificates generated on the fly by openssl. Every negative case must
# be rejected before any signature is used; the valid CA-signed case must
# be accepted.
#
# Usage: run-gnutls-verify-tests.sh [path-to-test-crypto]
#
# SPDX-License-Identifier: GPL-2.0-or-later

TEST_CRYPTO=${1:-bin/test-crypto}
case "$TEST_CRYPTO" in
/*) ;;
*) TEST_CRYPTO="$PWD/$TEST_CRYPTO" ;;
esac
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT" || exit 1

TMP=$(mktemp -d /tmp/vpnc-gnutls-verify.XXXXXX)
trap 'rm -rf "$TMP"' EXIT INT TERM

# The chain case below depends on GnuTLS verifying each presented
# link pairwise. The OpenSSL backend builds its own chain from the
# trusted store instead, so it does not exercise that link.
if ldd "$TEST_CRYPTO" 2>/dev/null | grep -q "libgnutls"; then
	BACKEND=gnutls
else
	BACKEND=openssl
fi

failures=0
checked=0

# run_case <name> <accept|reject> <ca-file> <cert...>
# Reject cases use the shipped sig/dec fixtures: verification fails
# before test-crypto reads them. The accept case generates its own
# sig/dec pair from the leaf key.
run_case() {
	name=$1
	want=$2
	ca=$3
	shift 3
	checked=$((checked + 1))
	if [ "$want" = accept ]; then
		# Plaintext for the raw RSA operation: a leading 0x01 byte
		# keeps the value below the 2048-bit modulus (a fully
		# random 256-byte value is not, about one run in ten) while
		# still filling all 256 bytes, so the decrypted result
		# keeps its full size.
		printf '\001' >"$TMP/dec.bin"
		head -c 255 /dev/urandom >>"$TMP/dec.bin"
		if ! openssl rsautl -decrypt -in "$TMP/dec.bin" \
			-out "$TMP/sig.bin" -inkey "$TMP/valid.key" -raw \
			2>/dev/null || [ ! -s "$TMP/sig.bin" ]; then
			echo "FAIL $name: could not generate sig/dec pair"
			failures=$((failures + 1))
			return
		fi
		sig="$TMP/sig.bin"
		dec="$TMP/dec.bin"
	else
		sig=src/test/sig_data.bin
		dec=src/test/dec_data.bin
	fi
	out=$("$TEST_CRYPTO" "$sig" "$dec" "$ca" "$@" 2>&1)
	rc=$?
	if [ "$want" = accept ]; then
		if [ $rc -eq 0 ]; then
			echo "PASS $name (accepted)"
		else
			echo "FAIL $name: expected accept, got exit $rc: $out"
			failures=$((failures + 1))
		fi
	else
		if [ $rc -ne 0 ]; then
			case "$out" in
			*"Error verifying chain"*)
				echo "PASS $name (rejected, exit $rc)"
				;;
			*)
				echo "FAIL $name: expected chain rejection, got exit $rc: $out"
				failures=$((failures + 1))
				;;
			esac
		else
			echo "FAIL $name: expected reject, but chain was accepted"
			failures=$((failures + 1))
		fi
	fi
}

gen() {
	# gen <name> <openssl-args...>: run openssl, abort the script on failure
	"$@" >/dev/null 2>&1 || {
		echo "FAIL setup: $*" >&2
		exit 1
	}
}

cd "$TMP" || exit 1

# Trusted CA and an unrelated rogue CA.
gen openssl req -x509 -newkey rsa:2048 -keyout ca.key -out ca.pem \
	-days 365 -nodes -subj "/CN=Test CA" \
	-addext "basicConstraints=critical,CA:TRUE" \
	-addext "keyUsage=critical,keyCertSign,cRLSign"
gen openssl req -x509 -newkey rsa:2048 -keyout rogue-ca.key -out rogue-ca.pem \
	-days 365 -nodes -subj "/CN=Rogue CA" \
	-addext "basicConstraints=critical,CA:TRUE" \
	-addext "keyUsage=critical,keyCertSign,cRLSign"
# Rogue CA with the same subject DN as the trusted CA, but a different key.
gen openssl req -x509 -newkey rsa:2048 -keyout same-dn-ca.key \
	-out same-dn-ca.pem -days 365 -nodes -subj "/CN=Test CA" \
	-addext "basicConstraints=critical,CA:TRUE" \
	-addext "keyUsage=critical,keyCertSign,cRLSign"

# Leaf key and CSR, shared by the signed cases.
gen openssl req -newkey rsa:2048 -keyout valid.key -out valid.csr \
	-nodes -subj "/CN=vpn.example"

# Valid leaf, signed by the trusted CA.
gen openssl x509 -req -in valid.csr -CA ca.pem -CAkey ca.key \
	-CAcreateserial -out valid.pem -days 365 \
	-extfile /dev/stdin <<EOF
basicConstraints=CA:FALSE
EOF

# Leaf signed by the rogue CA (wrong CA).
gen openssl x509 -req -in valid.csr -CA rogue-ca.pem -CAkey rogue-ca.key \
	-CAcreateserial -out wrong-ca.pem -days 365 \
	-extfile /dev/stdin <<EOF
basicConstraints=CA:FALSE
EOF

# Leaf whose issuer DN is the trusted CA's, but signed with the rogue
# key that shares that DN (bad signature against the trusted CA).
gen openssl x509 -req -in valid.csr -CA same-dn-ca.pem -CAkey same-dn-ca.key \
	-CAcreateserial -out bad-sig.pem -days 365 \
	-extfile /dev/stdin <<EOF
basicConstraints=CA:FALSE
EOF

# Unrelated self-signed leaf.
gen openssl req -x509 -newkey rsa:2048 -keyout selfsigned.key \
	-out selfsigned.pem -days 365 -nodes -subj "/CN=rogue"

# Unrelated self-signed leaf with a SHA-1 signature: the weak
# algorithm alone must not excuse an untrusted issuer.
gen openssl req -x509 -newkey rsa:2048 -keyout selfsigned-sha1.key \
	-out selfsigned-sha1.pem -days 365 -nodes -subj "/CN=rogue" -sha1

# Intermediate with the trusted CA's subject DN but a different key,
# signed by the trusted CA (bad signature in the issuer check).
gen openssl req -newkey rsa:2048 -keyout same-dn-int.key \
	-out same-dn-int.csr -nodes -subj "/CN=Test CA"
gen openssl x509 -req -in same-dn-int.csr -CA ca.pem -CAkey ca.key \
	-CAcreateserial -out same-dn-int.pem -days 365 \
	-extfile /dev/stdin <<EOF
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
EOF

# Expired and not-yet-valid leaves, via openssl ca for explicit dates.
cat >ca.cnf <<EOF
[ ca ]
default_ca = myca
[ myca ]
database = $TMP/index.txt
new_certs_dir = $TMP
serial = $TMP/serial
private_key = $TMP/ca.key
certificate = $TMP/ca.pem
default_md = sha256
policy = pol
copy_extensions = none
unique_subject = no
[ pol ]
commonName = supplied
[ usr ]
basicConstraints = CA:FALSE
EOF
touch index.txt
echo 1000 >serial
gen openssl ca -batch -config ca.cnf -startdate 20200101000000Z \
	-enddate 20210101000000Z -in valid.csr -out expired.pem \
	-extensions usr
gen openssl ca -batch -config ca.cnf -startdate 20300101000000Z \
	-enddate 20310101000000Z -in valid.csr -out not-yet-valid.pem \
	-extensions usr

cd "$ROOT" || exit 1

run_case "valid CA-signed leaf" accept "$TMP/ca.pem" "$TMP/valid.pem"
run_case "unrelated self-signed leaf" reject "$TMP/ca.pem" "$TMP/selfsigned.pem"
run_case "SHA-1 self-signed leaf" reject "$TMP/ca.pem" "$TMP/selfsigned-sha1.pem"
run_case "wrong-CA leaf" reject "$TMP/ca.pem" "$TMP/wrong-ca.pem"
run_case "bad-signature leaf" reject "$TMP/ca.pem" "$TMP/bad-sig.pem"
run_case "expired leaf" reject "$TMP/ca.pem" "$TMP/expired.pem"
run_case "not-yet-valid leaf" reject "$TMP/ca.pem" "$TMP/not-yet-valid.pem"
if [ "$BACKEND" = gnutls ]; then
	run_case "bad-signature issuer in chain" reject "$TMP/ca.pem" \
		"$TMP/valid.pem" "$TMP/same-dn-int.pem"
else
	echo "SKIP bad-signature issuer in chain (OpenSSL builds its own chain)"
fi

echo "checked $checked cases, $failures failures"
[ "$failures" -eq 0 ]
