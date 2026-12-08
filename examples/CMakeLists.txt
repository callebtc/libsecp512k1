function(add_example name)
  set(target_name ${name}_example)
  add_executable(${target_name} ${name}.c)
  target_include_directories(${target_name} PRIVATE
    ${PROJECT_SOURCE_DIR}/include
  )
  target_link_libraries(${target_name}
    secp512k1_common
    secp512k1
    $<$<PLATFORM_ID:Windows>:bcrypt>
  )
  add_test(NAME secp512k1.example.${name} COMMAND ${target_name})
  set_tests_properties(secp512k1.example.${name} PROPERTIES
    LABELS secp512k1_example
  )
endfunction()

add_example(ecdsa)

if(SECP512K1_ENABLE_MODULE_ECDH)
  add_example(ecdh)
endif()

if(SECP512K1_ENABLE_MODULE_SCHNORRSIG)
  add_example(schnorr)
endif()

if(SECP512K1_ENABLE_MODULE_ELLSWIFT)
  add_example(ellswift)
endif()

if(SECP512K1_ENABLE_MODULE_MUSIG)
  add_example(musig)
endif()

if(SECP512K1_ENABLE_MODULE_SILENTPAYMENTS)
  add_example(silentpayments)
endif()
