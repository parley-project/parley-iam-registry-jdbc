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
 */
package us.bringardner.parley.iam.registry.jdbc;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

import us.bringardner.parley.iam.ScramCredentials;

/**
 * Makes and checks the one stored value a password becomes: SCRAM-SHA-256 credentials (iam2
 * decision 63). The same value checks a SCRAM login, which is handed it, and a plain password
 * over TLS, which {@link #verify} checks by deriving the stored key from the typed password. The
 * values are the ones ScramMechanism in parley-net makes (PBKDF2 with HMAC-SHA-256, no SASLprep),
 * so a value made by one can be used by the other. Nothing here can recover a password.
 */
final class ScramPassword {

	/** Iterations for a new value, as the file registry uses for SCRAM. */
	static final int DEFAULT_ITERATIONS = 4096;

	private static final int SALT_BYTES = 16;
	private static final SecureRandom RANDOM = new SecureRandom();

	private ScramPassword() {
	}

	/** @return the credentials for a password, with a new random salt and {@link #DEFAULT_ITERATIONS}; the caller clears the password */
	static ScramCredentials create(char[] password) {
		return create(password, DEFAULT_ITERATIONS);
	}

	/** @return the credentials for a password, with a new random salt and this many iterations */
	static ScramCredentials create(char[] password, int iterations) {
		byte[] salt = new byte[SALT_BYTES];
		RANDOM.nextBytes(salt);
		return derive(password, salt, iterations);
	}

	/** @return the credentials for a password with this salt and iteration count */
	static ScramCredentials derive(char[] password, byte[] salt, int iterations) {
		byte[] salted = salted(password, salt, iterations);
		try {
			return new ScramCredentials(salt, iterations, sha256(hmac(salted, "Client Key")), hmac(salted, "Server Key"));
		} finally {
			Arrays.fill(salted, (byte) 0);
		}
	}

	/** @return true when the password is the one these credentials were made from */
	static boolean verify(char[] password, ScramCredentials stored) {
		if (password == null || stored == null || stored.getIterations() < 1 || stored.getSalt().length == 0) {
			return false;
		}
		ScramCredentials again = derive(password, stored.getSalt(), stored.getIterations());
		return MessageDigest.isEqual(again.getStoredKey(), stored.getStoredKey());
	}

	private static byte[] salted(char[] password, byte[] salt, int iterations) {
		PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, 256);
		try {
			return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException("PBKDF2WithHmacSHA256 is not available", e);
		} finally {
			spec.clearPassword();
		}
	}

	private static byte[] hmac(byte[] key, String data) {
		try {
			Mac mac = Mac.getInstance("HmacSHA256");
			mac.init(new SecretKeySpec(key, "HmacSHA256"));
			return mac.doFinal(data.getBytes(java.nio.charset.StandardCharsets.UTF_8));
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException("HmacSHA256 is not available", e);
		}
	}

	private static byte[] sha256(byte[] data) {
		try {
			return MessageDigest.getInstance("SHA-256").digest(data);
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException("SHA-256 is not available", e);
		}
	}
}
