#pragma once
#include <stdbool.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
bool parcel_sign(const char *app,const char *key,const char *password,const char *profile,bool dylib);
bool parcel_identity(const char *key,const char *password,const char *out,double *expiry);
bool parcel_profile(const char *profile,const char *out);
bool parcel_cms(const unsigned char *signature,size_t length,const unsigned char *cd,size_t size,const char *cert);
bool parcel_entitlements(const char *binary,const char *out);
#ifdef __cplusplus
}
#endif
