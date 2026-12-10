/**
 * <PRE>
 *
 * Copyright 2026 <A href="http://bringardner.us/tony">Tony Bringardner</A>
 *
 *
 *   Licensed under the Apache License, Version 2.0 (the "License");
 *   you may not use this file except in compliance with the License.
 *   You may obtain a copy of the License at
 *
 *       <A href="http://www.apache.org/licenses/LICENSE-2.0">http://www.apache.org/licenses/LICENSE-2.0</A>
 *
 *   Unless required by applicable law or agreed to in writing, software
 *   distributed under the License is distributed on an "AS IS" BASIS,
 *   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *   See the License for the specific language governing permissions and
 *   limitations under the License.
 *  </PRE>
 *
 *
 *	@author Tony Bringardner
 *
 *
 */
package us.bringardner.parley.iam.registry.jdbc;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.util.Locale;

/**
 * How the registry makes the indexed lookup_key of a credential that names its user: the
 * lower-case hex SHA-256 of a bearer token, or of a certificate's encoding. A token itself is
 * never stored, only this hash (iam2 decisions 19 and 23).
 */
public final class LookupKeys {

	private LookupKeys() {
	}

	/**
	 * @param token the bearer token
	 * @return the key to store and to look up
	 */
	public static String token(String token) {
		return hex(token.getBytes(java.nio.charset.StandardCharsets.UTF_8));
	}

	/**
	 * @param certificate the client's own certificate
	 * @return the key to store and to look up
	 * @throws CertificateEncodingException when the certificate can't be encoded
	 */
	public static String certificate(Certificate certificate) throws CertificateEncodingException {
		return hex(certificate.getEncoded());
	}

	private static String hex(byte[] data) {
		try {
			byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
			StringBuilder buf = new StringBuilder(digest.length * 2);
			for (byte b : digest) {
				buf.append(String.format(Locale.ROOT, "%02x", b & 0xff));
			}
			return buf.toString();
		} catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException("SHA-256 is not available", e);
		}
	}
}
