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

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * A salted PBKDF2 password hash in the format the file registry uses, so a hash can move
 * between the two: {@code {PBKDF2}iterations:salt:hash} with PBKDF2WithHmacSHA256, a 16-byte
 * salt and a 256-bit hash, the salt and hash in Base64. Nothing here can recover a password.
 */
public final class PasswordHash {

	/** Starts every hash. */
	public static final String PREFIX = "{PBKDF2}";
	/** Iterations for a new hash. */
	public static final int DEFAULT_ITERATIONS = 210000;

	private static final String ALGORITHM = "PBKDF2WithHmacSHA256";
	private static final int SALT_BYTES = 16;
	private static final int HASH_BITS = 256;

	private PasswordHash() {
	}

	/**
	 * @param password the password; the caller clears it
	 * @return a new salted hash with {@link #DEFAULT_ITERATIONS}
	 */
	public static String hash(char[] password) {
		return hash(password, DEFAULT_ITERATIONS);
	}

	/**
	 * @param password the password; the caller clears it
	 * @param iterations how many rounds; more is slower to check and to guess
	 * @return a new salted hash
	 */
	public static String hash(char[] password, int iterations) {
		byte[] salt = new byte[SALT_BYTES];
		new SecureRandom().nextBytes(salt);
		byte[] hash = pbkdf2(password, salt, iterations, HASH_BITS);
		Base64.Encoder enc = Base64.getEncoder();
		return PREFIX + iterations + ":" + enc.encodeToString(salt) + ":" + enc.encodeToString(hash);
	}

	/**
	 * @param password what the client sent; the caller clears it
	 * @param stored a value made by {@link #hash(char[])}
	 * @return true when the password matches; false for a wrong password or a malformed value
	 */
	public static boolean verify(char[] password, String stored) {
		if (password == null || stored == null || !stored.startsWith(PREFIX)) {
			return false;
		}
		String[] parts = stored.substring(PREFIX.length()).split(":");
		if (parts.length != 3) {
			return false;
		}
		try {
			int iterations = Integer.parseInt(parts[0]);
			byte[] salt = Base64.getDecoder().decode(parts[1]);
			byte[] expected = Base64.getDecoder().decode(parts[2]);
			if (iterations < 1 || expected.length == 0) {
				return false;
			}
			return MessageDigest.isEqual(expected, pbkdf2(password, salt, iterations, expected.length * 8));
		} catch (IllegalArgumentException e) {
			return false;
		}
	}

	private static byte[] pbkdf2(char[] password, byte[] salt, int iterations, int bits) {
		PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, bits);
		try {
			return SecretKeyFactory.getInstance(ALGORITHM).generateSecret(spec).getEncoded();
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException(ALGORITHM + " is not available", e);
		} finally {
			spec.clearPassword();
		}
	}
}
