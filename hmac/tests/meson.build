hmac_tester = executable('hmac_sha3_224_tester',
			 [ 'hmac_sha3_224_tester.c', internal_src ],
			 include_directories: [ include_internal_dirs ],
			 dependencies: leancrypto
			 )
hmac_sha2_256_tester = executable('hmac_sha2_256_tester',
				  [ 'hmac_sha2_256_tester.c', internal_src ],
				  include_directories: [ include_internal_dirs ],
				  dependencies: leancrypto
				 )

hmac_sha2_512_tester = executable('hmac_sha2_512_tester',
				  [ 'hmac_sha2_512_tester.c', internal_src ],
				  include_directories: [ include_internal_dirs ],
				  dependencies: leancrypto
				 )

if get_option('sha2-256').enabled()
	# Static library: the tester calls the internal lc_hmac_final_internal
	# and alg_status_set_result.
	hmac_final_err_tester = executable('hmac_final_err_tester',
					   [ 'hmac_final_err_tester.c' ],
					   include_directories: [
						include_dirs,
						include_internal_dirs
					   ],
					   dependencies: leancrypto_static_lib
					  )
	test('HMAC final error', hmac_final_err_tester,
	     suite: regression,
	     should_fail: fips140_negative_expect_fail)
endif

if (get_option('sha2-256').enabled() and get_option('sha3').enabled() and
    get_option('hkdf').enabled() and get_option('kdf_ctr').enabled() and
    get_option('kdf_fb').enabled() and get_option('kdf_dpi').enabled() and
    get_option('pbkdf2').enabled())
	hmac_xof_tester = executable('hmac_xof_tester',
				     [ 'hmac_xof_tester.c', internal_src ],
				     include_directories: [ include_internal_dirs ],
				     dependencies: leancrypto
				    )
	test('HMAC XOF rejection', hmac_xof_tester, suite: regression,
	     should_fail: fips140_negative_expect_fail)
endif

if (get_option('sha2-256').enabled() and get_option('ascon').enabled() and
    get_option('hkdf').enabled() and get_option('kdf_ctr').enabled() and
    get_option('pbkdf2').enabled())
	hmac_block_tester = executable('hmac_block_tester',
				       [ 'hmac_block_tester.c', internal_src ],
				       include_directories: [ include_internal_dirs ],
				       dependencies: leancrypto
				      )
	test('HMAC digest larger than block', hmac_block_tester,
	     suite: regression, should_fail: fips140_negative_expect_fail)
endif

if (get_option('sha2-256').enabled() and get_option('ascon').enabled() and
    get_option('hkdf').enabled() and get_option('kdf_ctr').enabled())
	hmac_nokey_tester = executable('hmac_nokey_tester',
				       [ 'hmac_nokey_tester.c', internal_src ],
				       include_directories: [ include_internal_dirs ],
				       dependencies: leancrypto
				      )
	test('HMAC without a key', hmac_nokey_tester, suite: regression,
	     should_fail: fips140_negative_expect_fail)
endif

test('HMAC SHA2-256', hmac_sha2_256_tester, suite: regression)
test('HMAC SHA2-512', hmac_sha2_512_tester, suite: regression)
test('HMAC SHA3-224', hmac_tester, suite: regression)
