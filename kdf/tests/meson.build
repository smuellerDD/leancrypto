if get_option('hkdf').enabled()
	hkdf_tester = executable('hkdf_tester',
				 [ 'hkdf_tester.c', internal_src ],
				 include_directories: [ include_internal_dirs ],
				 dependencies: leancrypto
				)
	test('KDF HKDF', hkdf_tester, suite: regression)
endif

if get_option('kdf_ctr').enabled()
	kdf_ctr_tester = executable('kdf_ctr_tester',
				    [ 'kdf_ctr_tester.c', internal_src ],
				include_directories: [ include_internal_dirs ],
				dependencies: leancrypto
				)
	test('KDF Counter', kdf_ctr_tester, suite: regression)
endif

if get_option('kdf_fb').enabled()
	kdf_fb_tester = executable('kdf_fb_tester',
				   [ 'kdf_fb_tester.c', internal_src ],
				   include_directories: [ include_internal_dirs ],
				   dependencies: leancrypto
				  )
	test('KDF Feedback', kdf_fb_tester, suite: regression)
endif

if get_option('kdf_dpi').enabled()
	kdf_dpi_tester = executable('kdf_dpi_tester',
				    [ 'kdf_dpi_tester.c', internal_src ],
				    include_directories: [ include_internal_dirs ],
				    dependencies: leancrypto
				   )
	test('KDF Double Pipeline', kdf_dpi_tester, suite: regression)
endif

if get_option('pbkdf2').enabled()
	pbkdf2_tester = executable('pbkdf2_tester',
				   [ 'pbkdf2_tester.c', internal_src ],
				   include_directories: [ include_internal_dirs ],
				   dependencies: leancrypto
				   )
	test('KDF PBKDF2', pbkdf2_tester, suite: regression)
endif

if (get_option('sha2-256').enabled() and get_option('hkdf').enabled() and
    get_option('kdf_ctr').enabled() and get_option('kdf_fb').enabled() and
    get_option('kdf_dpi').enabled())
	# Static library: the tester calls the internal alg_status_set_result.
	kdf_final_err_tester = executable('kdf_final_err_tester',
					  [ 'kdf_final_err_tester.c' ],
					  include_directories: [
						include_dirs,
						include_internal_dirs
					  ],
					  dependencies: leancrypto_static_lib
					 )
	test('KDF final error', kdf_final_err_tester,
	     suite: regression,
	     should_fail: fips140_negative_expect_fail)
endif
