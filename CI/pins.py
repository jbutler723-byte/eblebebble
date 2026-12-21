from pathlib import Path
root = Path(__file__).resolve().parent.parent
def pin(path):
    if not path.is_file():
        return "0"  # No device trust anchor configured. DER decoding fails closed.
    return ",".join(map(str, path.read_bytes()))
print("static const unsigned char profilePin[]={" + pin(root/"CI/profile-signer.der") + "};")
print("#if TARGET_OS_SIMULATOR && DEBUG")
print("static const unsigned char testPin[]={" + pin(root/"Fixtures/test-signer.der") + "};")
print("#endif")
