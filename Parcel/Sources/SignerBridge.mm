#include "SignerBridge.h"
#include <openssl/cms.h>
#include <openssl/pkcs12.h>
#include <fstream>
#include <memory>
#include "bundle.h"
#include "macho.h"
#ifdef __APPLE__
#include <TargetConditionals.h>
#endif
#include "pin.h"
namespace ldid { std::string Analyze(const void *,size_t); }
template<class T, auto F> struct Release {
    void operator()(T *p) const { F(p); }
};
template<class T, auto F> using Owner = std::unique_ptr<T,Release<T,F>>;
using Buffer = Owner<BIO,BIO_free>;
using Cert = Owner<X509,X509_free>;
using Message = Owner<CMS_ContentInfo,CMS_ContentInfo_free>;
static bool writeBytes(const char *path,const char *data,size_t size) {
    std::ofstream file(path,std::ios::binary);
    file.write(data,size);
    file.close();
    return file.good();
}
bool parcel_identity(const char *key,const char *password,const char *out,double *expiry) try {
    Buffer input(BIO_new_file(key,"rb"));
    Owner<PKCS12,PKCS12_free> p(input ? d2i_PKCS12_bio(input.get(),nullptr) : nullptr);
    EVP_PKEY *k=nullptr;
    X509 *x=nullptr;
    int ok=p && PKCS12_parse(p.get(),password,&k,&x,nullptr);
    Owner<EVP_PKEY,EVP_PKEY_free> priv(k);
    Cert cert(x);
    struct tm tm={};
    if (!ok || !x || !k || X509_check_private_key(x,k)!=1 ||
        X509_cmp_current_time(X509_get0_notBefore(x))!=-1 ||
        !ASN1_TIME_to_tm(X509_get0_notAfter(x),&tm)) return false;
    *expiry=timegm(&tm);
    Buffer output(BIO_new_file(out,"wb"));
    return output && i2d_X509_bio(output.get(),x)==1;
} catch (...) { return false; }
static bool verify(CMS_ContentInfo *cms,X509 *leaf,BIO *input,BIO *output) {
    if (!cms || !leaf || sk_CMS_SignerInfo_num(CMS_get0_SignerInfos(cms))!=1) return false;
    auto certs=sk_X509_new_null();
    if (!certs) return false;
    bool ok=sk_X509_push(certs,leaf)>0 && CMS_verify(cms,certs,nullptr,input,output,
        CMS_BINARY|CMS_NOINTERN|CMS_NO_SIGNER_CERT_VERIFY)==1;
    sk_X509_free(certs);
    return ok;
}
bool parcel_profile(const char *path,const char *out) {
    Buffer in(BIO_new_file(path,"rb")), output(BIO_new_file(out,"wb"));
    Message cms(in ? d2i_CMS_bio(in.get(),nullptr) : nullptr);
    if (!cms || sk_CMS_SignerInfo_num(CMS_get0_SignerInfos(cms.get()))!=1) return false;
    const unsigned char *p=profilePin;
    Cert cert(sizeof profilePin > 1 ? d2i_X509(nullptr,&p,sizeof profilePin) : nullptr);
#if TARGET_OS_SIMULATOR && DEBUG
    auto signer=sk_CMS_SignerInfo_value(CMS_get0_SignerInfos(cms.get()),0);
    if (!cert || CMS_SignerInfo_cert_cmp(signer,cert.get())!=0) {
        p=testPin;
        cert.reset(d2i_X509(nullptr,&p,sizeof testPin));
    }
#endif
    return output && cert && X509_cmp_current_time(X509_get0_notBefore(cert.get()))==-1 &&
        X509_cmp_current_time(X509_get0_notAfter(cert.get()))==1 &&
        verify(cms.get(),cert.get(),nullptr,output.get());
}
bool parcel_cms(const unsigned char *sig,size_t len,const unsigned char *cd,size_t size,const char *path) {
    Buffer in(BIO_new_file(path,"rb")), data(BIO_new_mem_buf(cd,(int)size));
    Cert cert(in ? d2i_X509_bio(in.get(),nullptr) : nullptr);
    Message cms(d2i_CMS_ContentInfo(nullptr,&sig,len));
    return data && cms && CMS_is_detached(cms.get())==1 && verify(cms.get(),cert.get(),data.get(),nullptr);
}
struct ParcelNode {
    static bool seal(const char *path,ZSignAsset &asset) {
        ZBundle bundle;
        bundle.m_strAppFolder=path;
        bundle.m_pSignAsset=&asset;
        bundle.m_bForceSign=true;
        jvalue node;
        node["path"]="/";
        return bundle.GetSignFolderInfo(path,node,true) && bundle.SignNode(node);
    }
};
bool parcel_sign(const char *app,const char *key,const char *pw,const char *profile,bool dylib) try {
    ZSignAsset asset;
    if (!asset.Init("",key,profile,"",pw,false,true,false)) return false;
    if (!dylib) return ParcelNode::seal(app,asset);
    ZMachO macho;
    return macho.Init(app) && macho.Sign(&asset,true,"","","","");
} catch (...) { return false; }
bool parcel_entitlements(const char *binary,const char *out) try {
    std::ifstream f(binary,std::ios::binary);
    std::string bytes((std::istreambuf_iterator<char>(f)),{});
    if (bytes.empty()) return false;
    auto xml=ldid::Analyze(bytes.data(),bytes.size());
    return !xml.empty() && writeBytes(out,xml.data(),xml.size());
} catch (...) { return false; }
