package cn.mhook.npatch;

import bin.mt.apksign.key.SignatureKey;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;

/* loaded from: /tmp/out219/classes.dex */
public class DerSignatureKey implements SignatureKey {
    private final File certFile;
    private final File keyFile;

    public DerSignatureKey(File file, File file2) {
        this.certFile = file;
        this.keyFile = file2;
    }

    @Override // bin.mt.apksign.key.SignatureKey
    public X509Certificate getCertificate() throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(Files.readAllBytes(this.certFile.toPath())));
    }

    @Override // bin.mt.apksign.key.SignatureKey
    public PrivateKey getPrivateKey() throws Exception {
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(this.keyFile.toPath())));
    }
}
