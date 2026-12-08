prefix=@CMAKE_INSTALL_PREFIX@
libdir=@CMAKE_INSTALL_FULL_LIBDIR@
includedir=@CMAKE_INSTALL_FULL_INCLUDEDIR@

Name: libpgpr
Description: Legacy OpenPGP packet parsing and signature verification library
Version: @PROJECT_VERSION@
Libs: -L${libdir} -lpgpr
Cflags: -I${includedir}
