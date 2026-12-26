json_test_script = find_program('status_tester_json.sh', required: true)

conversion_be_le = executable('conversion_be_le',
			      [ 'conversion_be_le.c', internal_src ],
			      include_directories: [ include_internal_dirs ],
			      dependencies: leancrypto
			      )

test('Conversion LE<->BE', conversion_be_le, suite: regression)

if seeded_rng != 0
	memcmp_secure_test = executable('memcmp_secure_test',
					[ 'memcmp_secure_test.c', internal_src ],
					include_directories: [ include_internal_dirs ],
					dependencies: leancrypto
					)

	test('memcmp secure', memcmp_secure_test, timeout: 600,
	     suite: regression,
	     should_fail: fips140_negative_expect_fail)

	memcpy_secure_test = executable('memcpy_secure_test',
					[ 'memcpy_secure_test.c', internal_src ],
					include_directories: [ include_internal_dirs ],
					dependencies: leancrypto
					)

	test('memcpy secure', memcpy_secure_test, timeout: 600,
	     suite: regression,
	     should_fail: fips140_negative_expect_fail)

	fips_error_state = executable('fips_error_state',
			   [ 'fips_error_state.c', internal_src ],
			   include_directories: [ include_dirs,
						  include_internal_dirs ],
			   dependencies: leancrypto_static_lib,
			  )
	test('FIPS error state', fips_error_state, suite: regression)
endif

status_tester = executable('status_tester',
			   [ 'status_tester.c', internal_src ],
			   include_directories: [ include_internal_dirs ],
			   dependencies: leancrypto
			  )
test('Status', status_tester, suite: regression)
test('Status JSON', json_test_script, args: [ status_tester.full_path() ],
     suite: regression)

uuid_tester = executable('uuid_tester',
			   [ 'uuid_tester.c', internal_src ],
			   include_directories: [ include_internal_dirs ],
			   dependencies: leancrypto
			  )
test('UUID', uuid_tester, suite: regression)

zeroize_tester = executable('zeroize_tester',
			   [ 'zeroize_tester.c', internal_src ],
			   include_directories: [ include_internal_dirs ],
			   dependencies: leancrypto
			  )
test('Zeroize', zeroize_tester, suite: regression)

if (get_option('sha3').enabled() and
    get_option('hmac').enabled() and
    get_option('enable_selftests').enabled())
	rerun_selftests_tester = executable('rerun_selftests_tester',
			   [ 'rerun_selftests_tester.c', internal_src ],
			   include_directories: [ include_internal_dirs ],
			   dependencies: [ leancrypto_fips, fips_integrity_hasher_dep ]
			  )
	rerun_one_selftest_tester = executable('rerun_one_selftest_tester',
			   [ 'rerun_one_selftest_tester.c', internal_src ],
			   include_directories: [ include_internal_dirs ],
			   dependencies: leancrypto
			  )
	disable_selftests_tester = executable('disable_selftests_tester',
			   [ 'disable_selftests_tester.c', internal_src ],
			   include_directories: [ include_internal_dirs ],
			   dependencies: leancrypto
			  )
	fips_degraded_mode = executable('fips_degraded_mode',
			   [ 'fips_degraded_mode.c', internal_src ],
			   include_directories: [ include_dirs,
						  include_internal_dirs ],
			   dependencies: leancrypto_static_lib,
			  )

	test('Rerun selftests', rerun_selftests_tester, suite: regression)
	test('Rerun one selftest', rerun_one_selftest_tester, suite: regression,
	     should_fail: fips140_negative_expect_fail)
	test('Disable selftests', disable_selftests_tester, suite: regression,
	     should_fail: fips140_negative_expect_fail)
	test('FIPS degraded mode', fips_degraded_mode, suite: regression,
	     should_fail: fips140_negative_expect_fail)

	if (get_option('aes_cbc').enabled() and
	    get_option('aes_gcm').enabled() and
	    get_option('kmac').enabled() and
	    get_option('drbg_hmac').enabled() and
	    get_option('sha2-256').enabled() and
	    get_option('sha2-512').enabled())
		zeroise_error_state = executable('zeroise_error_state_tester',
				   [ 'zeroise_error_state_tester.c',
				     internal_src ],
				   include_directories: [ include_dirs,
							  include_internal_dirs ],
				   dependencies: leancrypto_static_lib,
				  )
		test('Zeroisation in error state', zeroise_error_state,
		     suite: regression,
		     should_fail: fips140_negative_expect_fail)
	endif
endif

if (get_option('dilithium_87').enabled() or
    get_option('sphincs_shake_128f').enabled())
	signature_ph_length = executable('signature_ph_length',
			   [ 'signature_ph_length.c', internal_src ],
			   include_directories: [ include_dirs,
						  include_internal_dirs ],
			   dependencies: leancrypto_static_lib,
			  )
	test('Signature pre-hash digest length', signature_ph_length,
	     suite: regression, should_fail: fips140_negative_expect_fail)
endif

if ((get_option('dilithium_87').enabled() or
     get_option('dilithium_65').enabled() or
     get_option('dilithium_44').enabled()) and
    (get_option('sha2-256').enabled() and
     get_option('sha2-512').enabled()) and
    get_option('freestanding').disabled())
	tester_kat = executable('tester_kat',
			[ 'tester_kat.c', internal_src, arch_src ],
			include_directories: [
				include_dirs,
				include_internal_dirs
			],
			dependencies: leancrypto
			)
endif
