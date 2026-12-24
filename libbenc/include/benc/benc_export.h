#ifndef BENC_EXPORT_H
#define BENC_EXPORT_H

#if defined(_WIN32) || defined(__CYGWIN__)
#  ifdef BENC_BUILDING_DLL
#    define BENC_API __declspec(dllexport)
#  elif defined(BENC_STATIC)
#    define BENC_API
#  else
#    define BENC_API __declspec(dllimport)
#  endif
#else
#  define BENC_API __attribute__((visibility("default")))
#endif

#endif /* BENC_EXPORT_H */