certdir = meson.project_source_root() + '/asn1/tests/testcerts/'
include_asn1_internal = include_directories([ '../src' ])

if get_option('x509_parser').enabled()
	asn1_tester = executable('asn1_tester',
			 [ 'asn1_tester.c',
			   '../../apps/src/lc_x509_generator_file_helper.c',
			   '../../apps/src/lc_x509_generator_checker.c',
			   '../../apps/src/lc_x509_generator_print.c',
			   internal_src, arch_src ],
			 include_directories: [ include_dirs, include_internal_dirs ],
			 dependencies: leancrypto_static_lib
			 )

	# Disable test on Windows as the gmtime correspondence API is deprecated
	if host_machine.system() != 'windows'
		gmtime_tester = executable('gmtime_tester',
				[ 'gmtime_tester.c' ],
				include_directories: [ include_internal_dirs ],
				dependencies: leancrypto,
				)
		test('X.509 gmtime', gmtime_tester, suite: regression)
	endif

	pem_roundtrip_tester = executable('pem_roundtrip_tester',
			[ 'pem_roundtrip_tester.c' ],
			include_directories: [ include_internal_dirs ],
			dependencies: leancrypto,
			)
	test('PEM encode / decode round trip', pem_roundtrip_tester,
	     suite: regression)

	if (dilithium_enabled)
		test('X.509 ML-DSA87 Root CA', asn1_tester,
		args: [ '-x', '-f', certdir + 'ml-dsa87_cacert.der', '--check-ca',
			'--check-selfsigned', '--issuer-cn', 'leancrypto test CA',
			'--subject-cn', 'leancrypto test CA',
			'--valid-from', '1729527728', '--valid-to', '2044210606',
			'--skid', '0a0b0c0d0e0f',
			'--akid', '0a0b0c0d0e0f',
			'--check-time' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)

		test('X.509 ML-DSA65 Int 1 CA', asn1_tester,
		args: [ '-x', '-f', certdir + 'ml-dsa65_int1.der', '--check-ca',
			'--issuer-cn', 'leancrypto test CA',
			'--subject-cn', 'leancrypto test int1',
			'--valid-from', '1729527728', '--valid-to', '2044210606',
			'--skid', '0b0c0d0e0f0001', '--akid', '0a0b0c0d0e0f',
			'--check-time' ],
			suite: regression)

		test('X.509 ML-DSA44 Int 2 CA', asn1_tester,
		args: [ '-x', '-f', certdir + 'ml-dsa44_int2.der', '--check-ca',
			'--issuer-cn', 'leancrypto test int1',
			'--subject-cn', 'leancrypto test int2',
			'--valid-from', '1729527728', '--valid-to', '2044210606',
			'--skid', '0c0d0e0f000102', '--akid', '0b0c0d0e0f0001',
			'--check-time' ],
			suite: regression)

		test('X.509 ML-DSA87 Leaf', asn1_tester,
		args: [ '-x', '-f', certdir + 'ml-dsa87_leaf.der', '--check-noca',
			'--issuer-cn', 'leancrypto test int2',
			'--subject-cn', 'localhost',
			'--valid-from', '1729527728', '--valid-to', '2044210606',
			'--skid', '0d0e0f00010203', '--akid', '0c0d0e0f000102',
			'--check-time' ],
			suite: regression)
	endif

	# Self-signed certificates whose OIDs name a different ML-DSA parameter
	# set than the key they carry
	if (get_option('dilithium_87').enabled() and
	    get_option('dilithium_65').enabled())
		test('X.509 refused - ML-DSA87 key with ML-DSA65 OID', asn1_tester,
		args: [ '-x', '-f', certdir + 'ml-dsa87_cacert_oid65.der',
			'--check-selfsigned' ],
			suite: regression, should_fail: true)
	endif

	if (get_option('dilithium_ed25519').enabled() and
	    get_option('dilithium_65').enabled() and
	    get_option('dilithium_44').enabled())
		test('X.509 refused - ML-DSA65-ED25519 key with ML-DSA44-ED25519 OID',
		asn1_tester,
		args: [ '-x', '-f', certdir + 'ml-dsa65-ed25519_cacert_oid44.der',
			'--check-selfsigned' ],
			suite: regression, should_fail: true)
	endif

	if get_option('dilithium_ed25519').enabled()
		test('X.509 ML-DSA44-ED25519 Int 2 CA', asn1_tester,
		args: [ '-x', '-f', certdir + 'ml-dsa44-ed25519_int2.der', '--check-ca',
			'--issuer-cn', 'leancrypto test int1',
			'--subject-cn', 'leancrypto test int2',
			'--valid-from', '1729527728', '--valid-to', '2044210606',
			'--skid', '0c0d0e0f000102', '--akid', '0b0c0d0e0f0001',
			'--check-time' ],
			suite: regression)

		test('X.509 ED25519 Int 2 CA', asn1_tester,
		args: [ '-x', '-f', certdir + 'ed25519_int2.der', '--check-ca',
			'--issuer-cn', 'leancrypto test int1',
			'--subject-cn', 'leancrypto test int2',
			'--valid-from', '1729527728', '--valid-to', '2044210606',
			'--skid', '0c0d0e0f000102', '--akid', '0b0c0d0e0f0001',
			'--check-time' ],
			suite: regression)
	endif

	if (get_option('sphincs_shake_128s').enabled())
		test('X.509 SLH-DSA-SHAKE-128S Leaf', asn1_tester,
		args: [ '-x', '-f', certdir + 'slh-dsa-shake-128s_leaf.der', '--check-noca',
			'--issuer-cn', 'leancrypto test int2',
			'--subject-cn', 'localhost',
			'--valid-from', '1729527728', '--valid-to', '2044210606',
			'--skid', '0d0e0f00010203', '--akid', '0c0d0e0f000102',
			'--check-time' ],
			suite: regression)
	endif

	if get_option('pkcs7_debug').enabled()
		test('X.509 Root CA', asn1_tester,
		args: [ '-x', '-f', certdir + 'cacert.der', '--check-ca',
			'--check-selfsigned', '--issuer-cn', 'leancrypto test CA',
			'--subject-cn', 'leancrypto test CA',
			'--valid-from', '1728850606', '--valid-to', '2044210606',
			'--unsupported-sig',
			'--skid', '3f95183ace35cfee4178814b2f9d55bb0d6e9dfc',
			'--akid', '3f95183ace35cfee4178814b2f9d55bb0d6e9dfc',
			'--check-time' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)
		test('X.509 Intermediate 1 CA', asn1_tester,
		args: [ '-x', '-f', certdir + 'int-1-cert-rsa.der', '--check-ca',
			'--check-noselfsigned', '--issuer-cn', 'leancrypto test CA',
			'--subject-cn', 'leancrypto intermediate 1',
			'--valid-from', '1729526143', '--valid-to', '1761062143',
			'--unsupported-sig',
			'--skid', 'cdc07b83cd20a358c46bf0c30d60b721dcb8c5fd',
			'--akid', '3f95183ace35cfee4178814b2f9d55bb0d6e9dfc' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)
		test('X.509 Intermediate 2 CA', asn1_tester,
		args: [ '-x', '-f', certdir + 'int-2-cert-rsa.der', '--check-ca',
			'--check-noselfsigned', '--issuer-cn', 'leancrypto intermediate 1',
			'--subject-cn', 'leancrypto intermediate 2',
			'--valid-from', '1729526144', '--valid-to', '1761062144',
			'--unsupported-sig',
			'--skid', '5904df832b2d318935924d439716e8b5cb0bdc02',
			'--akid', 'cdc07b83cd20a358c46bf0c30d60b721dcb8c5fd' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)
		test('X.509 Leaf Cert', asn1_tester,
		args: [ '-x', '-f', certdir + 'leaf-cert-rsa.der', '--check-noca',
			'--check-noselfsigned', '--issuer-cn', 'leancrypto intermediate 2',
			'--subject-cn', 'leancrypto.leaf.san', '--valid-from', '1729527728',
			'--valid-to', '1761063728', '--unsupported-sig', '--eku', '16',
			'--san-dns', 'leancrypto.leaf.san',
			'--skid', '585e7bee1e3aa0268bf72897e12816fab730b0eb',
			'--akid', '31aad81c43a60ee696b2f97500318668ac6ffe00' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)
		test('X.509 Leaf Cert', asn1_tester,
		args: [ '-x', '-f', certdir + 'leaf-cert-rsa.der', '--check-noca',
			'--check-noselfsigned', '--issuer-cn', 'leancrypto intermediate 2',
			'--subject-cn', 'leancrypto@leaf.san', '--valid-from', '1729527728',
			'--valid-to', '1761063728', '--unsupported-sig', '--eku', '16',
			'--san-email', 'leancrypto@leaf.san',
			'--skid', '585e7bee1e3aa0268bf72897e12816fab730b0eb',
			'--akid', '31aad81c43a60ee696b2f97500318668ac6ffe00' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)
	endif
endif

if get_option('x509_generator').enabled()
	x509_gen_tester = executable('x509_gen_tester',
			 [ 'x509_gen_tester.c',
			   internal_src, arch_src ],
			 include_directories: [ include_internal_dirs ],
			 dependencies: leancrypto
			 )

	# Issuer == Subject, no AKID
	test('X.509 self-signed', x509_gen_tester,
	     args: [ '--eku', '50', '--ca', '--keyusage', '64',
		     '--skid', '0102030405', '--valid-from', '1729527728',
		     '--valid-to', '1761063728', '--subject-cn', 'leancrypto',
		     '--issuer-cn', 'leancrypto',
		     '--serial', '0102030405060708', '--check-selfsigned' ],
	     suite: regression,
	     should_fail: fips140_negative_expect_fail)

	# Issuer != Subject, no AKID
	test('X.509 not self-signed', x509_gen_tester,
	     args: [ '--eku', '50', '--ca', '--keyusage', '64',
		     '--skid', '0102030405', '--valid-from', '1729527728',
		     '--valid-to', '1761063728', '--subject-cn', 'leancrypto',
		     '--issuer-cn', 'othercert',
		     '--serial', '0102030405060708', '--check-noselfsigned' ],
	     suite: regression,
	     should_fail: fips140_negative_expect_fail)

	asn1_enc_tester = executable('asn1_enc_tester',
			 [ 'asn1_enc_tester.c',
			   'x509_extensions_test_asn1.c',
			   internal_src, arch_src ],
			 include_directories:
			 [ include_dirs,
			   include_internal_dirs,
			   include_asn1_internal
			 ],
			 dependencies: leancrypto_static_lib
			 )
	test('X.509 Generator 1', asn1_enc_tester,
	     args: [ '--eku', '50', '--ca', '--san-dns', 'leancrypto',
		     '--san-ip', '1.1.1.1', '--keyusage', '64',
		     '--skid', '0102030405', '--akid', '08090a0b',
		     '--valid-from', '1729527728', '--valid-to', '1761063728',
		     '--subject-cn', 'subject', '--issuer-cn', 'issuer',
		     '--serial', '0102030405060708' ],
	     suite: regression,
	     should_fail: fips140_negative_expect_fail)

	# This should fail because the parser mandates the serial number
	test('X.509 Generator 2', asn1_enc_tester,
	     args: [ '--eku', '50', '--ca', '--san-dns', 'leancrypto',
		     '--san-ip', '1.1.1.1', '--keyusage', '64',
		     '--skid', '0102030405', '--akid', '08090a0b',
		     '--valid-from', '1729527728', '--valid-to', '1761063728',
		     '--subject-cn', 'subject', '--issuer-cn', 'issuer' ],
	     should_fail: true, suite: regression)

	# This should fail because the parser mandates the issuer
	test('X.509 Generator 3', asn1_enc_tester,
	     args: [ '--eku', '50', '--ca', '--san-dns', 'leancrypto',
		     '--san-ip', '1.1.1.1', '--keyusage', '64',
		     '--skid', '0102030405', '--akid', '08090a0b',
		     '--valid-from', '1729527728', '--valid-to', '1761063728',
		     '--subject-cn', 'subject',
		     '--serial', '0102030405060708' ],
	     should_fail: true, suite: regression)

	# This should fail because the parser mandates the subject
	test('X.509 Generator 4', asn1_enc_tester,
	     args: [ '--eku', '50', '--ca', '--san-dns', 'leancrypto',
		     '--san-ip', '1.1.1.1', '--keyusage', '64',
		     '--skid', '0102030405', '--akid', '08090a0b',
		     '--valid-from', '1729527728', '--valid-to', '1761063728',
		     '--issuer-cn', 'issuer',
		     '--serial', '0102030405060708' ],
	     should_fail: true, suite: regression)

	test('X.509 Generator 5', asn1_enc_tester,
	     args: [ '--eku', '50', '--ca', '--san-dns', 'leancrypto',
		     '--san-ip', '1.1.1.1', '--keyusage', '64',
		     '--skid', '0102030405', '--akid', '08090a0b',
		     '--subject-cn', 'subject', '--issuer-cn', 'issuer',
		     '--serial', '0102030405060708' ],
	     suite: regression,
	     should_fail: fips140_negative_expect_fail)

	test('X.509 Generator 6', asn1_enc_tester,
	     args: [ '--ca', '--san-dns', 'leancrypto',
		     '--san-ip', '1.1.1.1', '--keyusage', '64',
		     '--skid', '0102030405', '--akid', '08090a0b',
		     '--valid-from', '1729527728', '--valid-to', '1761063728',
		     '--subject-cn', 'subject', '--issuer-cn', 'issuer',
		     '--serial', '0102030405060708' ],
	     suite: regression,
	     should_fail: fips140_negative_expect_fail)

	test('X.509 Generator 7', asn1_enc_tester,
	     args: [ '--san-dns', 'leancrypto',
		     '--san-ip', '1.1.1.1', '--keyusage', '64',
		     '--skid', '0102030405', '--akid', '08090a0b',
		     '--valid-from', '1729527728', '--valid-to', '1761063728',
		     '--subject-cn', 'subject', '--issuer-cn', 'issuer',
		     '--serial', '0102030405060708' ],
	     suite: regression,
	     should_fail: fips140_negative_expect_fail)

	test('X.509 Generator 8', asn1_enc_tester,
	     args: [ '--san-ip', '1.1.1.1', '--keyusage', '64',
		     '--skid', '0102030405', '--akid', '08090a0b',
		     '--valid-from', '1729527728', '--valid-to', '1761063728',
		     '--subject-cn', 'subject', '--issuer-cn', 'issuer',
		     '--serial', '0102030405060708' ],
	     suite: regression,
	     should_fail: fips140_negative_expect_fail)

	test('X.509 Generator 9', asn1_enc_tester,
	     args: [ '--keyusage', '64',
		     '--skid', '0102030405', '--akid', '08090a0b',
		     '--valid-from', '1729527728', '--valid-to', '1761063728',
		     '--subject-cn', 'subject', '--issuer-cn', 'issuer',
		     '--serial', '0102030405060708' ],
	     suite: regression,
	     should_fail: fips140_negative_expect_fail)

	test('X.509 Generator 10', asn1_enc_tester,
	     args: [ '--skid', '0102030405', '--akid', '08090a0b',
		     '--valid-from', '1729527728', '--valid-to', '1761063728',
		     '--subject-cn', 'subject', '--issuer-cn', 'issuer',
		     '--serial', '0102030405060708' ],
	     suite: regression,
	     should_fail: fips140_negative_expect_fail)

	test('X.509 Generator 11', asn1_enc_tester,
	     args: [ '--akid', '08090a0b',
		     '--valid-from', '1729527728', '--valid-to', '1761063728',
		     '--subject-cn', 'subject', '--issuer-cn', 'issuer',
		     '--serial', '0102030405060708' ],
	     suite: regression,
	     should_fail: fips140_negative_expect_fail)

	test('X.509 Generator 12', asn1_enc_tester,
	     args: [ '--valid-from', '1729527728', '--valid-to', '1761063728',
		     '--subject-cn', 'subject', '--issuer-cn', 'issuer',
		     '--serial', '0102030405060708' ],
	     suite: regression,
	     should_fail: fips140_negative_expect_fail)

	test('X.509 Generator 13', asn1_enc_tester,
		args: [ '--eku', '50', '--ca', '--san-dns', 'leancrypto',
			'--san-ip', '1.1.1.1', '--keyusage', '64',
			'--skid', '0102030405', '--akid', '08090a0b',
			'--valid-from', '1729527728', '--valid-to', '2524608000',
			'--subject-cn', 'subject', '--issuer-cn', 'issuer',
			'--serial', '0102030405060708' ],
		suite: regression,
		should_fail: fips140_negative_expect_fail)

	asn1_extensions_enc_tester = executable('asn1_extensions_enc_tester',
			 [ 'asn1_extensions_enc_tester.c',
			   'x509_extensions_test_asn1.c',
			   internal_src, arch_src ],
			 include_directories:
			 [ include_dirs,
			   include_internal_dirs,
			   include_asn1_internal
			 ],
			 dependencies: leancrypto_static_lib
			 )

	# Iterate through all flags being set / unset
	test('X.509 Ext EKU 1', asn1_extensions_enc_tester,
	     args: [ '--eku', '24' ],
	     suite: regression)
	test('X.509 Ext EKU 2', asn1_extensions_enc_tester,
	     args: [ '--eku', '56' ],
	     suite: regression)
	test('X.509 Ext EKU 3', asn1_extensions_enc_tester,
	     args: [ '--eku', '120' ],
	     suite: regression)
	test('X.509 Ext EKU 4', asn1_extensions_enc_tester,
	     args: [ '--eku', '248' ],
	     suite: regression)
	test('X.509 Ext EKU 5', asn1_extensions_enc_tester,
	     args: [ '--eku', '504' ],
	     suite: regression)
	test('X.509 Ext EKU 6', asn1_extensions_enc_tester,
	     args: [ '--eku', '1016' ],
	     suite: regression)
	test('X.509 Ext EKU 7', asn1_extensions_enc_tester,
	     args: [ '--eku', '1008' ],
	     suite: regression)
	test('X.509 Ext EKU 8', asn1_extensions_enc_tester,
	     args: [ '--eku', '992' ],
	     suite: regression)
	test('X.509 Ext EKU 9', asn1_extensions_enc_tester,
	     args: [ '--eku', '960' ],
	     suite: regression)
	test('X.509 Ext EKU 10', asn1_extensions_enc_tester,
	     args: [ '--eku', '896' ],
	     suite: regression)
	test('X.509 Ext EKU 11', asn1_extensions_enc_tester,
	     args: [ '--eku', '768' ],
	     suite: regression)

	test('X.509 Ext EKU CA', asn1_extensions_enc_tester,
	     args: [ '--eku', '50', '--ca' ],
	     suite: regression)
	test('X.509 Ext EKU CA SANEmail', asn1_extensions_enc_tester,
	     args: [ '--eku', '50', '--ca', '--san-email', 'smueller@a.b' ],
	     suite: regression)
	test('X.509 Ext EKU CA SANDNS', asn1_extensions_enc_tester,
	     args: [ '--eku', '50', '--ca', '--san-dns', 'smueller' ],
	     suite: regression)
	test('X.509 Ext EKU CA SAN[DNS|IP]', asn1_extensions_enc_tester,
	     args: [ '--eku', '50', '--ca', '--san-dns', 'smueller',
		     '--san-ip', '1.1.1.1' ],
	     suite: regression)
	test('X.509 Ext EKU CA SAN[DNS|IP] KU', asn1_extensions_enc_tester,
	     args: [ '--eku', '50', '--ca', '--san-dns', 'smueller',
		     '--san-ip', '1.1.1.1', '--keyusage', '96' ],
	     suite: regression)
	test('X.509 Ext EKU CA SAN[DNS|IP] KU SKID', asn1_extensions_enc_tester,
	     args: [ '--eku', '50', '--ca', '--san-dns', 'smueller',
		     '--san-ip', '1.1.1.1', '--keyusage', '96',
		     '--skid', '0102030405' ],
	     suite: regression)
	test('X.509 Ext EKU CA SAN[DNS|IP] KU SKID AKID', asn1_extensions_enc_tester,
	     args: [ '--eku', '50', '--ca', '--san-dns', 'smueller',
		     '--san-ip', '1.1.1.1', '--keyusage', '96',
		     '--skid', '0102030405', '--akid', '08090a0b' ],
	     suite: regression)
	test('X.509 Ext EKU SAN[DNS|IP] KU SKID AKID', asn1_extensions_enc_tester,
	     args: [ '--eku', '96', '--san-dns', 'smueller',
		     '--san-ip', '1.1.1.1', '--keyusage', '96',
		     '--skid', '0102030405', '--akid', '08090a0b' ],
	     suite: regression)
	test('X.509 Ext SAN[DNS|IP] KU SKID AKID', asn1_extensions_enc_tester,
	     args: [ '--san-dns', 'smueller',
		     '--san-ip', '1.1.1.1', '--keyusage', '96',
		     '--skid', '0102030405', '--akid', '08090a0b' ],
	     suite: regression)
	test('X.509 Ext SANIP KU SKID AKID', asn1_extensions_enc_tester,
	     args: [ '--san-ip', '1.1.1.1', '--keyusage', '96',
		     '--skid', '0102030405', '--akid', '08090a0b' ],
	     suite: regression,)
	test('X.509 Ext KU SKID AKID', asn1_extensions_enc_tester,
	     args: [ '--keyusage', '96',
		     '--skid', '0102030405', '--akid', '08090a0b' ],
	     suite: regression,)
	test('X.509 Ext SKID AKID', asn1_extensions_enc_tester,
	     args: [ '--skid', '0102030405', '--akid', '08090a0b' ],
	     suite: regression)
	test('X.509 Ext AKID', asn1_extensions_enc_tester,
	     args: [ '--akid', '08090a0b' ],
	     suite: regression)

	asn1_eku_enc_tester = executable('asn1_eku_enc_tester',
			 [ 'asn1_eku_enc_tester.c',
			   'x509_extensions_test_asn1.c',
			   internal_src, arch_src ],
			 include_directories:
			 [ include_dirs,
			   include_internal_dirs,
			   include_asn1_internal
			 ],
			 dependencies: leancrypto_static_lib
			 )
	test('X.509 EKU 8', asn1_eku_enc_tester, args: [ '--eku', '8' ],
	     suite: regression)
	test('X.509 EKU 16', asn1_eku_enc_tester, args: [ '--eku', '16' ],
	     suite: regression)
	test('X.509 EKU 32', asn1_eku_enc_tester, args: [ '--eku', '32' ],
	     suite: regression)
	test('X.509 EKU 64', asn1_eku_enc_tester, args: [ '--eku', '64' ],
	     suite: regression)
	test('X.509 EKU 128', asn1_eku_enc_tester, args: [ '--eku', '128' ],
	     suite: regression)
	test('X.509 EKU 256', asn1_eku_enc_tester, args: [ '--eku', '256' ],
	     suite: regression)
	test('X.509 EKU 512', asn1_eku_enc_tester, args: [ '--eku', '512' ],
	     suite: regression)

	x509_siggen_sigver_tester = executable('x509_siggen_sigver_tester',
			 [ 'x509_siggen_sigver_tester.c',
			   '../../apps/src/lc_x509_generator_file_helper.c',
			   internal_src, arch_src ],
			 include_directories: [ include_dirs,
						include_internal_dirs ],
			 dependencies: leancrypto_static_lib
			 )
	x509_decode_encode_tester = executable('x509_decode_encode_tester',
			 [ 'x509_decode_encode_tester.c',
			   '../../apps/src/lc_x509_generator_file_helper.c',
			   '../../apps/src/lc_x509_generator_print.c',
			   internal_src, arch_src ],
			 include_directories: [ include_dirs,
						include_internal_dirs ],
			 dependencies: leancrypto
			 )

	if (get_option('dilithium_87').enabled())
		test('X.509 ML-DSA87 Leaf Signature', x509_siggen_sigver_tester,
			args: [ '--sk-file', certdir + 'ml-dsa87_leaf.privkey',
				'--x509-cert', certdir + 'ml-dsa87_leaf.der' ],
				suite: regression,
				should_fail: fips140_negative_expect_fail)

		# Expanded-only PKCS#8 key whose tr does not match its key material
		test('X.509 refused - ML-DSA87 key inconsistent tr',
			x509_decode_encode_tester,
			args: [ '--sk-file', certdir + 'ml-dsa87_cacert_badtr.privkey',
				'--x509-cert', certdir + 'ml-dsa87_cacert.der' ],
			suite: regression, should_fail: true)
	endif

	if (get_option('sphincs_shake_128f').enabled())
		test('X.509 SLH-DSA-SHAKE-128f Signature',
			x509_siggen_sigver_tester,
			args: [ '--sk-file', certdir + 'slh-dsa-shake-128f_leaf.privkey',
				'--x509-cert', certdir + 'slh-dsa-shake-128f_leaf.der' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)

		test('X.509 SLH-DSA-SHAKE-256s Encode/Decode',
			x509_decode_encode_tester,
			args: [ '--sk-file', certdir + 'slh-dsa-shake-256s_cacert.privkey',
				'--x509-cert', certdir + 'slh-dsa-shake-256s_cacert.der' ],
			suite: regression, timeout: 1000,
			should_fail: fips140_negative_expect_fail)
	endif

	if get_option('dilithium_ed25519').enabled()
		test('X.509 Composite-ML-DSA44 Signature',
			x509_siggen_sigver_tester,
			args: [ '--sk-file', certdir + 'ml-dsa44-ed25519_int2.privkey',
				'--x509-cert', certdir + 'ml-dsa44-ed25519_int2.der' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)

		test('X.509 ED25519 Signature',
			x509_siggen_sigver_tester,
			args: [ '--sk-file', certdir + 'ed25519_int2.privkey',
				'--x509-cert', certdir + 'ed25519_int2.der' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)
	endif
	if get_option('dilithium_ed448').enabled()
		test('X.509 Composite-ML-DSA87 Signature',
			x509_siggen_sigver_tester,
			args: [ '--sk-file', certdir + 'ml-dsa87-ed448_cacert.privkey',
				'--x509-cert', certdir + 'ml-dsa87-ed448_cacert.der' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)

		test('X.509 ED448 Signature',
			x509_siggen_sigver_tester,
			args: [ '--sk-file', certdir + 'ed448_cacert.privkey',
				'--x509-cert', certdir + 'ed448_cacert.der' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)

		test('X.509 Composite-ML-DSA87 Encap/Decap',
			x509_decode_encode_tester,
			args: [ '--sk-file', certdir + 'ml-dsa87-ed448_cacert.privkey',
				'--x509-cert', certdir + 'ml-dsa87-ed448_cacert.der' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)
	endif

	# RFC 5280 DER rules: each certificate is ed448_cacert.der with one
	# change, and must be refused
	if get_option('ed448').enabled()
		test('X.509 refused - BER BOOLEAN critical flag', asn1_tester,
			args: [ '-x', '-f',
				certdir + 'ed448_cacert_ber_critical.der' ],
			suite: regression, should_fail: true)
		test('X.509 refused - BER BOOLEAN cA', asn1_tester,
			args: [ '-x', '-f',
				certdir + 'ed448_cacert_ber_ca.der' ],
			suite: regression, should_fail: true)
		test('X.509 refused - unknown version', asn1_tester,
			args: [ '-x', '-f',
				certdir + 'ed448_cacert_version5.der' ],
			suite: regression, should_fail: true)
		test('X.509 refused - critical unprocessed extension', asn1_tester,
			args: [ '-x', '-f',
				certdir + 'ed448_cacert_critical_unprocessed.der' ],
			suite: regression, should_fail: true)
		test('X.509 refused - trailing data', asn1_tester,
			args: [ '-x', '-f',
				certdir + 'ed448_cacert_trailing.der' ],
			suite: regression, should_fail: true)
		test('X.509 refused - empty serial number', asn1_tester,
			args: [ '-x', '-f',
				certdir + 'ed448_cacert_empty_serial.der' ],
			suite: regression, should_fail: true)
	endif

	if get_option('dilithium_ed25519').enabled()
		composite_sig_domsep = executable('composite_sig_domsep',
			 [ 'composite_sig_domsep.c' ],
			 include_directories: [ include_dirs, include_internal_dirs ],
			 dependencies: leancrypto_static_lib
			 )

		test('X.509 Composite Domain Separation',
			composite_sig_domsep, suite: regression,
			should_fail: fips140_negative_expect_fail)
	endif

	composite_sig_tester = executable('composite_sig_tester',
		[ 'composite_sig_tester.c' ],
		include_directories: [ include_dirs, include_internal_dirs ],
		dependencies: leancrypto_static_lib
		)

	test('X.509 Composite Signature',
		composite_sig_tester, suite: regression,
		should_fail: fips140_negative_expect_fail)
endif

if get_option('pkcs7_parser').enabled()
	pkcs7_trust_tester = executable('pkcs7_trust_tester',
			 [ 'pkcs7_trust_tester.c',
			   '../../apps/src/lc_x509_generator_file_helper.c',
			   internal_src, arch_src ],
			 include_directories: [ include_internal_dirs ],
			 dependencies: leancrypto
			 )

	if get_option('pkcs7_debug').enabled()
		test('PKCS7 Search Root CA', asn1_tester,
		args: [ '-p', '-f', certdir + 'cacert.der.p7b', '--check-ca',
			'--check-selfsigned', '--issuer-cn', 'leancrypto test CA',
			'--subject-cn', 'leancrypto test CA',
			'--unsupported-sig' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)

		test('PKCS7 Search Intermediate 1 CA', asn1_tester,
		args: [ '-p', '-f', certdir + 'cacert.der.p7b', '--check-ca',
			'--check-noselfsigned', '--issuer-cn', 'leancrypto test CA',
			'--subject-cn', 'leancrypto intermediate 1',
			'--unsupported-sig' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)
		test('PKCS7 Search Intermediate 2 CA', asn1_tester,
		args: [ '-p', '-f', certdir + 'cacert.der.p7b', '--check-ca',
			'--check-noselfsigned', '--issuer-cn', 'leancrypto intermediate 1',
			'--subject-cn', 'leancrypto intermediate 2',
			'--unsupported-sig' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)
		test('PKCS7 Search Leaf Cert', asn1_tester,
		args: [ '-p', '-f', certdir + 'cacert.der.p7b', '--check-noca',
			'--check-noselfsigned', '--issuer-cn', 'leancrypto intermediate 2',
			'--subject-cn', 'leancrypto.leaf.san',
			'--unsupported-sig', '--eku', '16' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)

		test('PKCS7 Full Validation - Unsupported Certs', asn1_tester,
			args: [ '-v', certdir + 'cacert.der',
				'-f', certdir + 'cacert.der.p7b' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)
	endif

	if (dilithium_enabled)
		test('PKCS7 Trust Validation - 1 CA Cert', pkcs7_trust_tester,
			args: [ '-f', certdir + 'ml-dsa87_cacert.der' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)
		test('PKCS7 Trust Validation - 2 CA Certs', pkcs7_trust_tester,
			args: [ '-f', certdir + 'ml-dsa87_cacert.der',
				'-f', certdir + 'ml-dsa65_int1.der' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)
		test('PKCS7 Trust Validation - 2 CA Certs no root', pkcs7_trust_tester,
			args: [ '-f', certdir + 'ml-dsa65_int1.der',
				'-f', certdir + 'ml-dsa87_cacert.der', '-e', '250' ],
			suite: regression)
		test('PKCS7 Trust Validation - 2 CA Certs broken chain', pkcs7_trust_tester,
			args: [ '-f', certdir + 'ml-dsa87_cacert.der',
				'-f', certdir + 'ml-dsa44_int2.der',
				'-e', '250' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)
		test('PKCS7 Trust Validation - 2 CA Certs no chain', pkcs7_trust_tester,
			args: [ '-f', certdir + 'ml-dsa65_int1.der',
				'-e', '250' ],
			suite: regression)

		test('PKCS7 Trust Validation - PKCS#7 with trust chain', pkcs7_trust_tester,
			args: [ '-f', certdir + 'ml-dsa87_cacert.der',
				'-p', certdir + 'ml-dsa.p7b',
				'-v', certdir + 'ml-dsa87_cacert.der' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)
		test('PKCS7 Trust Validation - PKCS#7 without trust chain', pkcs7_trust_tester,
			args: [ '-p', certdir + 'ml-dsa.p7b',
				'-v', certdir + 'ml-dsa87_cacert.der',
				'-e', '249' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)

		test('PKCS7 Trust Validation - PKCS#7 with pathlen', pkcs7_trust_tester,
			args: [ '-f', certdir + 'ml-dsa87_pathlen2_cacert.der',
				'-p', certdir + 'ml-dsa-passing-pathlen_pathlen2.p7b',
				'-v', certdir + 'ml-dsa87_pathlen2_cacert.der' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)

		# Failing validation:
		# * path length is 2
		# * CA pathlen in cert is 1
		# * the signer certificate carries the SKID of the intermediate
		#   1 CA certificate and the signer is identified with its
		#   issuer and serial number: the path length check of the
		#   intermediate 1 CA certificate must not be skipped due to the
		#   identical SKID
		test('PKCS7 Trust Validation - PKCS#7 with small pathlen and SKID copy',
			pkcs7_trust_tester,
			args: [ '-f', certdir + 'ml-dsa87_pathlen1_cacert.der',
				'-p', certdir + 'ml-dsa-skid-copy_pathlen1.p7b',
				'-v', certdir + 'ml-dsa87_pathlen1_cacert.der',
				'-e', '250' ],
			suite: regression,
			should_fail: fips140_negative_expect_fail)

		if (host_machine.system() != 'windows' and
		    get_option('efi').disabled() and
		    get_option('apps').enabled() and
		    get_option('x509_generator').enabled())

			# Failing validation:
			# * path length is 2
			# * CA pathlen in cert is 1
			test('PKCS7 Trust Validation - PKCS#7 with small pathlen 1',
				lc_pkcs7_generator,
				args: [	'--print',
					'--noout',
					'-i', certdir + 'ml-dsa87_pathlen1_cacert.der',
					'--x509-signer', certdir + 'ml-dsa87_pathlen1_leaf.der',
					'--signer-sk-file', certdir + 'ml-dsa87_pathlen1_leaf.privkey',
					'--x509-cert', certdir + 'ml-dsa44_pathlen1_int2.der',
					'--x509-cert', certdir + 'ml-dsa65_pathlen1_int1.der',
					'--x509-cert', certdir + 'ml-dsa87_pathlen1_cacert.der',
					'--trust-anchor', certdir + 'ml-dsa87_pathlen1_cacert.der',
					],
				suite: regression,
				should_fail: true)

			# Failing validation:
			# * path length is 2
			# * CA pathlen in cert is 1
			test('PKCS7 Trust Validation - PKCS#7 with small pathlen 2',
				lc_pkcs7_generator,
				args: [	'--print',
					'--noout',
					'-i', certdir + 'ml-dsa87_pathlen1_cacert.der',
					'--x509-signer', certdir + 'ml-dsa87_pathlen1_leaf.der',
					'--signer-sk-file', certdir + 'ml-dsa87_pathlen1_leaf.privkey',
					'--x509-cert', certdir + 'ml-dsa44_pathlen1_int2.der',
					'--trust-anchor', certdir + 'ml-dsa87_pathlen1_cacert.der',
					'--trust-anchor', certdir + 'ml-dsa65_pathlen1_int1.der',
					'--trust-anchor', certdir + 'ml-dsa44_pathlen1_int2.der',
					],
				suite: regression,
				should_fail: true)

			# Failing validation:
			# * path length is 2
			# * CA pathlen in cert is 1
			test('PKCS7 Trust Validation - PKCS#7 with small pathlen 3',
				lc_pkcs7_generator,
				args: [	'--print',
					'--noout',
					'-i', certdir + 'ml-dsa87_pathlen1_cacert.der',
					'--x509-signer', certdir + 'ml-dsa87_pathlen1_leaf.der',
					'--x509-cert', certdir + 'ml-dsa44_pathlen1_int2.der',
					'--x509-cert', certdir + 'ml-dsa65_pathlen1_int1.der',
					'--signer-sk-file', certdir + 'ml-dsa87_pathlen1_leaf.privkey',
					'--trust-anchor', certdir + 'ml-dsa87_pathlen1_cacert.der',
					'--trust-anchor', certdir + 'ml-dsa65_pathlen1_int1.der',
					],
				suite: regression,
				should_fail: true)

			# Failing validation:
			# * path length is 2
			# * CA pathlen in cert is 1
			# * the intermediate 1 CA certificate is only present
			#   in the trust store; the message holds a self-signed
			#   certificate with the same issuer, serial number and
			#   SKID instead: the path length check of the
			#   intermediate 1 CA certificate must still be applied
			test('PKCS7 Trust Validation - PKCS#7 with small pathlen and decoy root CA',
				lc_pkcs7_generator,
				args: [	'--print',
					'--noout',
					'-i', certdir + 'ml-dsa87_pathlen1_cacert.der',
					'--x509-signer', certdir + 'ml-dsa87_pathlen1_leaf.der',
					'--signer-sk-file', certdir + 'ml-dsa87_pathlen1_leaf.privkey',
					'--x509-cert', certdir + 'ml-dsa44_pathlen1_int2.der',
					'--x509-cert', certdir + 'ml-dsa44_pathlen1_decoy_int1.der',
					'--trust-anchor', certdir + 'ml-dsa87_pathlen1_cacert.der',
					'--trust-anchor', certdir + 'ml-dsa65_pathlen1_int1.der',
					],
				suite: regression,
				should_fail: true)

			# Passing validation:
			# * path length is 1
			# * CA pathlen in cert is 1
			test('PKCS7 Trust Validation - PKCS#7 with small pathlen 4',
				lc_pkcs7_generator,
				args: [	'--print',
					'--noout',
					'-i', certdir + 'ml-dsa87_pathlen1_cacert.der',
					'--x509-signer', certdir + 'ml-dsa44_pathlen1_int2.der',
					'--signer-sk-file', certdir + 'ml-dsa44_pathlen1_int2.privkey',
					'--x509-cert', certdir + 'ml-dsa65_pathlen1_int1.der',
					'--x509-cert', certdir + 'ml-dsa87_pathlen1_cacert.der',
					'--trust-anchor', certdir + 'ml-dsa87_pathlen1_cacert.der',
					],
				suite: regression,
				should_fail: fips140_negative_expect_fail)

			# Passing validation:
			# * path length is 1
			# * CA pathlen in cert is 1
			test('PKCS7 Trust Validation - PKCS#7 with small pathlen 5',
				lc_pkcs7_generator,
				args: [	'--print',
					'--noout',
					'-i', certdir + 'ml-dsa87_pathlen1_cacert.der',
					'--x509-signer', certdir + 'ml-dsa44_pathlen1_int2.der',
					'--signer-sk-file', certdir + 'ml-dsa44_pathlen1_int2.privkey',
					'--x509-cert', certdir + 'ml-dsa65_pathlen1_int1.der',
					'--trust-anchor', certdir + 'ml-dsa87_pathlen1_cacert.der',
					'--trust-anchor', certdir + 'ml-dsa65_pathlen1_int1.der'
					],
				suite: regression,
				should_fail: fips140_negative_expect_fail)


			# Failing validation:
			# * path length is 0
			# * CA pathlen in cert is 1
			test('PKCS7 Trust Validation - PKCS#7 with small pathlen 6',
				lc_pkcs7_generator,
				args: [	'--print',
					'--noout',
					'-i', certdir + 'ml-dsa87_pathlen0_cacert.der',
					'--x509-signer', certdir + 'ml-dsa44_pathlen0_int2.der',
					'--signer-sk-file', certdir + 'ml-dsa44_pathlen0_int2.privkey',
					'--x509-cert', certdir + 'ml-dsa87_pathlen0_cacert.der',
					'--trust-anchor', certdir + 'ml-dsa87_pathlen0_cacert.der',
					'--trust-anchor', certdir + 'ml-dsa65_pathlen1_int1.der'
					],
				suite: regression,
				should_fail: true)

			# Passing validation:
			# * path length is 0
			# * CA pathlen in cert is 0
			test('PKCS7 Trust Validation - PKCS#7 with small pathlen 7',
				lc_pkcs7_generator,
				args: [	'--print',
					'--noout',
					'-i', certdir + 'ml-dsa87_pathlen0_cacert.der',
					'--x509-signer', certdir + 'ml-dsa87_pathlen0_cacert.der',
					'--signer-sk-file', certdir + 'ml-dsa87_pathlen0_cacert.privkey',
					'--trust-anchor', certdir + 'ml-dsa87_pathlen0_cacert.der',
					],
				suite: regression,
				should_fail: fips140_negative_expect_fail)

			# Passing validation:
			# * path length is 2
			# * CA pathlen in cert is 2
			test('PKCS7 Trust Validation - PKCS#7 with small pathlen 8',
				lc_pkcs7_generator,
				args: [	'--print',
					'--noout',
					'-i', certdir + 'ml-dsa87_pathlen2_cacert.der',
					'--x509-signer', certdir + 'ml-dsa87_pathlen2_leaf.der',
					'--signer-sk-file', certdir + 'ml-dsa87_pathlen2_leaf.privkey',
					'--x509-cert', certdir + 'ml-dsa44_pathlen2_int2.der',
					'--x509-cert', certdir + 'ml-dsa65_pathlen2_int1.der',
					'--x509-cert', certdir + 'ml-dsa87_pathlen2_cacert.der',
					'--trust-anchor', certdir + 'ml-dsa87_pathlen2_cacert.der',
					],
				suite: regression,
				should_fail: fips140_negative_expect_fail)

			# Passing validation:
			# * path length is 2
			# * CA pathlen in cert is 2
			test('PKCS7 Trust Validation - PKCS#7 with small pathlen 9',
				lc_pkcs7_generator,
				args: [	'--print',
					'--noout',
					'-i', certdir + 'ml-dsa87_pathlen2_cacert.der',
					'--x509-signer', certdir + 'ml-dsa87_pathlen2_leaf.der',
					'--signer-sk-file', certdir + 'ml-dsa87_pathlen2_leaf.privkey',
					'--x509-cert', certdir + 'ml-dsa44_pathlen2_int2.der',
					'--trust-anchor', certdir + 'ml-dsa87_pathlen2_cacert.der',
					'--trust-anchor', certdir + 'ml-dsa65_pathlen2_int1.der',
					'--trust-anchor', certdir + 'ml-dsa44_pathlen2_int2.der',
					],
				suite: regression,
				should_fail: fips140_negative_expect_fail)

		endif
	endif
endif

if get_option('pkcs7_generator').enabled()
	pkcs7_trust_malicious1_tester = executable('pkcs7_trust_malicious1_tester',
		[ 'pkcs7_trust_malicious1_tester.c', internal_src ],
		include_directories: [ include_internal_dirs ],
		dependencies: leancrypto
		)
	test('PKCS7 Trust Validation - Malicious Cert chain',
		pkcs7_trust_malicious1_tester, suite: regression,
		should_fail: fips140_negative_expect_fail)
endif

