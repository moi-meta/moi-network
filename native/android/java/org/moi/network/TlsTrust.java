package org.moi.network;

import android.app.Application;
import android.net.http.X509TrustManagerExtensions;
import java.io.ByteArrayInputStream;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/** Only attach the VM at startup. Certificate work runs on the handshake thread. */
public final class TlsTrust {
    private static native void attach();
    public static void initialize(Application application) {
        System.loadLibrary("moi_tls");
        attach();
    }

    private static X509TrustManager manager() throws Exception {
        TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init((KeyStore) null);
        for (TrustManager tm : factory.getTrustManagers()) {
            if (tm instanceof X509TrustManager) return (X509TrustManager) tm;
        }
        throw new IllegalStateException("No Android trust manager");
    }

    static byte[][] roots() throws Exception {
        X509Certificate[] roots = manager().getAcceptedIssuers();
        byte[][] result = new byte[roots.length][];
        for (int i = 0; i < roots.length; i++) result[i] = roots[i].getEncoded();
        return result;
    }

    // Also enforce Android's host-specific trust policy before releasing the stream.
    static void check(byte[][] der, String host) throws Exception {
        CertificateFactory parser = CertificateFactory.getInstance("X.509");
        X509Certificate[] chain = new X509Certificate[der.length];
        for (int i = 0; i < der.length; i++)
            chain[i] = (X509Certificate) parser.generateCertificate(new ByteArrayInputStream(der[i]));
        new X509TrustManagerExtensions(manager()).checkServerTrusted(
            chain, chain[0].getPublicKey().getAlgorithm(), host);
    }
}
