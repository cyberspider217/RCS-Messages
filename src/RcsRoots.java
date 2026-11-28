// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import java.util.Base64;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.HashSet;
import java.security.GeneralSecurityException;
import java.security.cert.*;
import java.io.ByteArrayInputStream;

/** Supplies the distribution's public RCS CA certificates, separate from the peer's chain. */
final class RcsRoots {
    private static final String[] CA = {
        "MIICDzCCAZagAwIBAgIRANdv/apmjBc81zeXmMZFkDUwCgYIKoZIzj0EAwMwQDELMAkGA1UEBhMCVVMxEzARBgNVBAoMCkdvb2dsZSBMTEMxHDAaBgNVBAMME0FuZHJvaWQgTUxTIENBIC0gRzEwHhcNMjUwNjI3MTkyNDAzWhcNMzUwNjI1MTkyNDAzWjBAMQswCQYDVQQGEwJVUzETMBEGA1UECgwKR29vZ2xlIExMQzEcMBoGA1UEAwwTQW5kcm9pZCBNTFMgQ0EgLSBHMTB2MBAGByqGSM49AgEGBSuBBAAiA2IABOki9jG1KdAgaK8m+r4IQ0YwBwAuipfTqTaEgCU9ZVaFrXe1im4YHlfgGFdfuAuZaHziFmEQzYgkRpL+Izl4CwpXR3tm+xKbg95yKD0TCHgHC/d+Q7rtFgK5pevDlnsNi6NUMFIwDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBTBDZX8MEBymxVFnBXy3wQCf9+YvzASBgNVHRMBAf8ECDAGAQH/AgECMA0GBmeBEgIBBgQDAgECMAoGCCqGSM49BAMDA2cAMGQCMGW30c0Zw3OEamzykWrw6F+JFITd0jaIxxP6fs4tbTtFYSA2x4AASStirDr7otkm8wIwKoYOY8qeetvgiFjyoMJzQhuuAtjFRjoC6kMmVJebvucYaac+bn+nXKe86qLltrr+",
        "MIICKjCCAbCgAwIBAgIQPFHACVonCoU5jifRk5zLYTAKBggqhkjOPQQDAzBPMQswCQYDVQQGEwJVUzETMBEGA1UECgwKQXBwbGUgSW5jLjErMCkGA1UEAwwiQXBwbGUgUkNTIFNpZ25pbmcgRUNDIFJvb3QgQ0EgLSBHMTAeFw0yNTA2MTAxOTUzMzhaFw0zNTA2MDkwMDAwMDBaME8xCzAJBgNVBAYTAlVTMRMwEQYDVQQKDApBcHBsZSBJbmMuMSswKQYDVQQDDCJBcHBsZSBSQ1MgU2lnbmluZyBFQ0MgUm9vdCBDQSAtIEcxMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEt2/eUTIiuBujKAX+2VN/UEDolBz/HeMcN1ZkUBAvVl4dZTWjpiD6h8EJXKGW1YA//YXlnBe3ys0WuG5bUZvnexEg8O5wbmYYsPta8jIcf6mUZY2I1srWpuZmLyfU3GnUo1EwTzAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBR+SMfo/54yOas8VwZaE24MPXmySjAOBgNVHQ8BAf8EBAMCAQYwDQYGZ4ESAgEGBAMCAQEwCgYIKoZIzj0EAwMDaAAwZQIwMsvkLuPmEXRvfqpcS467LcAl3RRrQE3JfevBDjb8ijWAYxREDuOVTp5RooQQ2LN+AjEA0sTQwqKlcgV6z02F2Z7T2n6zPRFeT8dU3Z+aFGBX/tciCSilGx1dexp/+kGE5s+X"
    };

    /** Checks the issuer path during local certificate enrollment. */
    static void path(byte[][] chain, byte[][] roots) throws GeneralSecurityException {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        HashSet<TrustAnchor> pins = new HashSet<>();
        ArrayList<X509Certificate> cs = new ArrayList<>();
        for (byte[] root : roots) {
            X509Certificate ca = crt(cf, root);
            ca.checkValidity();
            if (ca.getBasicConstraints() < 0) throw new CertificateException("RCS trust anchor is not a CA");
            pins.add(new TrustAnchor(ca, null));
        }
        for (byte[] der : chain) cs.add(crt(cf, der));
        if (!cs.isEmpty() && pins.stream().anyMatch(a -> a.getTrustedCert().equals(cs.get(cs.size() - 1)))) cs.remove(cs.size() - 1);
        if (cs.isEmpty() || cs.get(0).getBasicConstraints() >= 0) throw new CertificateException("RCS enrollment needs an end-entity certificate");
        PKIXParameters pr = new PKIXParameters(pins);
        pr.setRevocationEnabled(false);
        CertPathValidator.getInstance("PKIX").validate(cf.generateCertPath(cs), pr);
    }

    /** Reads a DER certificate / throws a certificate error. */
    private static X509Certificate crt(CertificateFactory cf, byte[] der) throws CertificateException {
        ByteArrayInputStream in = new ByteArrayInputStream(der);
        X509Certificate cert = (X509Certificate) cf.generateCertificate(in);
        if (in.available() != 0 || !Arrays.equals(der, cert.getEncoded())) throw new CertificateException("Invalid RCS certificate encoding");
        return cert;
    }

    /** Returns fresh DER arrays for the two built-in RCS signing roots. */
    static byte[][] der() {
        return new byte[][]{Base64.getDecoder().decode(CA[0]), Base64.getDecoder().decode(CA[1])};
    }
}
