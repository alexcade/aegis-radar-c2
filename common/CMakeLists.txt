add_library(aegis_common STATIC
    src/types/geometry.cpp
    src/crypto/sha256.cpp
    src/crypto/hmac_sha256.cpp
    src/protocol/packet_codec.cpp
    src/network/udp_socket.cpp
)

add_library(aegis::common ALIAS aegis_common)

target_include_directories(aegis_common
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(aegis_common
    PRIVATE
        project_warnings
)

if(WIN32)
    target_link_libraries(aegis_common PUBLIC ws2_32)
endif()
