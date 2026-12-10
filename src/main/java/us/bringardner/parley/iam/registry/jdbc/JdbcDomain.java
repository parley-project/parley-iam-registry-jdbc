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

import java.io.IOException;
import java.security.cert.CertificateEncodingException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

import us.bringardner.parley.iam.Credential;
import us.bringardner.parley.iam.ScramCredentials;
import us.bringardner.parley.iam.StoredCredential;
import us.bringardner.parley.iam.StoredCredentialType;
import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.iam.credential.CertificateCredential;
import us.bringardner.parley.iam.credential.PasswordCredential;
import us.bringardner.parley.iam.credential.ProofCredential;
import us.bringardner.parley.iam.credential.TokenCredential;
import us.bringardner.parley.iam.domain.Domain;
import us.bringardner.parley.iam.domain.DomainChanges;
import us.bringardner.parley.iam.domain.DomainEntity;
import us.bringardner.parley.iam.domain.Group;
import us.bringardner.parley.iam.domain.LoginResult;
import us.bringardner.parley.iam.domain.Status;
import us.bringardner.parley.iam.domain.User;

/**
 * A domain read from the database. Every lookup goes through the view of active entities, so a
 * user or group that is not active, or whose domain is not, is not found (iam2 decision 34).
 *
 * <p>The credential types stored in iam_credential, and the mechanism names a domain lists in
 * iam_domain_auth_mechanism for them:
 * <ul>
 * <li>{@code scram-sha-256}: {@link ScramCredentials#format()} text, a user's password (decision 63).
 * It is handed to a protocol's check as a {@link ScramCredentials}, as the file registry does
 * (mechanism {@code scram-sha-256}), and it also checks a plain password, by deriving the stored key
 * from the typed one (mechanism {@code plain})</li>
 * <li>{@code ssh-public-keys}: one row for each key, handed to the check as text; mechanism {@code publickey}</li>
 * <li>{@code token}: lookup_key is {@link LookupKeys#token(String)}; mechanism {@code token}</li>
 * <li>{@code certificate}: lookup_key is {@link LookupKeys#certificate}; mechanism {@code certificate}</li>
 * </ul>
 * A credential whose expires time has passed is ignored.
 */
final class JdbcDomain implements Domain {

	static final String SCRAM = "scram-sha-256";
	static final String TOKEN = "token";
	static final String CERTIFICATE = "certificate";

	private static final String ENTITY_COLUMNS = "e.id, e.kind, e.name, e.status_id";
	private static final String NOT_EXPIRED = "(c.expires IS NULL OR c.expires > CURRENT_TIMESTAMP)";

	private final Db db;
	private final String id;
	private final String name;
	private final Status status;

	JdbcDomain(Db db, String id, String name, Status status) {
		this.db = db;
		this.id = id;
		this.name = name;
		this.status = status;
	}

	@Override
	public String getId() {
		return id;
	}

	@Override
	public String getName() {
		return name;
	}

	@Override
	public Status getStatus() {
		return status;
	}

	@Override
	public Set<String> getAuthenticationMechanisms() {
		try {
			return db.read(con -> {
				Set<String> ret = new TreeSet<>();
				try (PreparedStatement ps = con
						.prepareStatement("SELECT mechanism FROM iam_domain_auth_mechanism WHERE domain_id = ?")) {
					ps.setString(1, id);
					try (ResultSet rs = ps.executeQuery()) {
						while (rs.next()) {
							ret.add(Db.key(rs.getString(1)));
						}
					}
				}
				return Collections.unmodifiableSet(ret);
			});
		} catch (UserRegistryUnavailableException e) {
			return Collections.emptySet();
		}
	}

	@Override
	public Optional<User> findUser(String userName) throws UserRegistryUnavailableException {
		return db.read(con -> find(con, "user", userName).map(e -> (User) e));
	}

	@Override
	public Optional<Group> findGroup(String groupName) throws UserRegistryUnavailableException {
		return db.read(con -> find(con, "group", groupName).map(e -> (Group) e));
	}

	private Optional<JdbcEntity> find(Connection con, String kind, String entityName) throws SQLException {
		try (PreparedStatement ps = con.prepareStatement("SELECT " + ENTITY_COLUMNS
				+ " FROM iam_active_entity e WHERE e.domain_id = ? AND e.kind = ? AND e.name_key = ?")) {
			ps.setString(1, id);
			ps.setString(2, kind);
			ps.setString(3, Db.key(entityName));
			try (ResultSet rs = ps.executeQuery()) {
				return rs.next() ? Optional.of(JdbcEntity.from(db, this, con, rs)) : Optional.empty();
			}
		}
	}

	@Override
	public List<User> getUsers() throws UserRegistryUnavailableException {
		return db.read(con -> {
			List<User> ret = new ArrayList<>();
			for (JdbcEntity e : list(con, "user")) {
				ret.add((User) e);
			}
			return ret;
		});
	}

	@Override
	public List<Group> getGroups() throws UserRegistryUnavailableException {
		return db.read(con -> {
			List<Group> ret = new ArrayList<>();
			for (JdbcEntity e : list(con, "group")) {
				ret.add((Group) e);
			}
			return ret;
		});
	}

	private List<JdbcEntity> list(Connection con, String kind) throws SQLException {
		List<JdbcEntity> ret = new ArrayList<>();
		try (PreparedStatement ps = con.prepareStatement("SELECT " + ENTITY_COLUMNS
				+ " FROM iam_active_entity e WHERE e.domain_id = ? AND e.kind = ? ORDER BY e.name_key")) {
			ps.setString(1, id);
			ps.setString(2, kind);
			try (ResultSet rs = ps.executeQuery()) {
				while (rs.next()) {
					ret.add(JdbcEntity.from(db, this, con, rs));
				}
			}
		}
		return ret;
	}

	@Override
	public List<DomainEntity> findByAttribute(String attribute, String value) throws UserRegistryUnavailableException {
		return db.read(con -> {
			List<DomainEntity> ret = new ArrayList<>();
			try (PreparedStatement ps = con.prepareStatement("SELECT " + ENTITY_COLUMNS
					+ " FROM iam_attribute a JOIN iam_active_entity e ON e.id = a.entity_id"
					+ " WHERE e.domain_id = ? AND a.name = ? AND a.attribute_value = ? ORDER BY e.name_key")) {
				ps.setString(1, id);
				ps.setString(2, attribute);
				ps.setString(3, value);
				try (ResultSet rs = ps.executeQuery()) {
					while (rs.next()) {
						ret.add(JdbcEntity.from(db, this, con, rs));
					}
				}
			}
			return ret;
		});
	}

	@Override
	public boolean supports(Class<? extends Credential> kind, StoredCredentialType stored) {
		String mechanism;
		if (kind == PasswordCredential.class) {
			mechanism = "plain";
		} else if (kind == TokenCredential.class) {
			mechanism = TOKEN;
		} else if (kind == CertificateCredential.class) {
			mechanism = CERTIFICATE;
		} else if (kind == ProofCredential.class && stored != null) {
			mechanism = mechanismFor(stored);
		} else {
			return false;
		}
		return mechanism != null && getAuthenticationMechanisms().contains(mechanism);
	}

	/** @return the mechanism name for a stored secret, or null when this registry has none */
	private static String mechanismFor(StoredCredentialType stored) {
		if (StoredCredentialType.SCRAM_SHA_256.equals(stored)) {
			return "scram-sha-256";
		}
		if (StoredCredentialType.SSH_PUBLIC_KEYS.equals(stored)) {
			return "publickey";
		}
		return null;
	}

	@Override
	public LoginResult authenticate(Credential credential) {
		try {
			if (credential instanceof PasswordCredential) {
				return password((PasswordCredential) credential);
			}
			if (credential instanceof ProofCredential) {
				return proof((ProofCredential) credential);
			}
			if (credential instanceof TokenCredential) {
				return byKey(TOKEN, LookupKeys.token(((TokenCredential) credential).getToken()), TOKEN);
			}
			if (credential instanceof CertificateCredential) {
				List<java.security.cert.Certificate> chain = ((CertificateCredential) credential).getChain();
				if (chain.isEmpty()) {
					return LoginResult.refused("no certificate");
				}
				try {
					return byKey(CERTIFICATE, LookupKeys.certificate(chain.get(0)), CERTIFICATE);
				} catch (CertificateEncodingException e) {
					return LoginResult.refused("the certificate can't be read");
				}
			}
			return LoginResult.unsupported("not a kind of credential this registry checks");
		} catch (UserRegistryUnavailableException e) {
			return LoginResult.unavailable(e.getMessage());
		}
	}

	/** The user and the stored values of one type, read first so no connection is held while they are checked. */
	private static final class Found {
		final JdbcEntity user;
		final List<String> values;

		Found(JdbcEntity user, List<String> values) {
			this.user = user;
			this.values = values;
		}
	}

	private Found findWithCredentials(String userName, String type) throws UserRegistryUnavailableException {
		return db.read(con -> {
			Optional<JdbcEntity> user = find(con, "user", userName);
			if (!user.isPresent()) {
				return null;
			}
			List<String> values = new ArrayList<>();
			try (PreparedStatement ps = con.prepareStatement("SELECT c.credential_value FROM iam_credential c"
					+ " WHERE c.user_id = ? AND c.credential_type = ? AND " + NOT_EXPIRED + " ORDER BY c.created, c.id")) {
				ps.setString(1, user.get().getId());
				ps.setString(2, type);
				try (ResultSet rs = ps.executeQuery()) {
					while (rs.next()) {
						values.add(rs.getString(1));
					}
				}
			}
			return new Found(user.get(), values);
		});
	}

	/** Checked when there is nothing to check a password against, so an unknown user takes as long to refuse as a known one. */
	private static final ScramCredentials NOTHING_TO_CHECK = ScramPassword.create("not a real password".toCharArray());

	private LoginResult password(PasswordCredential credential) throws UserRegistryUnavailableException {
		if (credential.getUser() == null) {
			return LoginResult.refused("no user name");
		}
		Found found = findWithCredentials(credential.getUser(), SCRAM);
		char[] password = credential.getPassword();
		try {
			if (found == null || found.values.isEmpty()) {
				ScramPassword.verify(password, NOTHING_TO_CHECK);
				return LoginResult.refused(found == null ? "unknown user" : "no password");
			}
			for (String stored : found.values) {
				if (ScramPassword.verify(password, ScramCredentials.parse(stored))) {
					return LoginResult.authenticated((User) found.user, "password");
				}
			}
		} finally {
			java.util.Arrays.fill(password, '\0');
		}
		return LoginResult.refused("wrong password");
	}

	/**
	 * For a proof run by the framework (the old login flow): the user's stored secret of this type, or
	 * null when the user is unknown or has none. A SCRAM value is handed over as a ScramCredentials, as
	 * the file registry does; for any other type the first stored value is handed over as text.
	 */
	StoredCredential findStored(String userName, StoredCredentialType type) throws UserRegistryUnavailableException {
		if (userName == null || type == null || (!StoredCredentialType.SCRAM_SHA_256.equals(type)
				&& !StoredCredentialType.SSH_PUBLIC_KEYS.equals(type))) {
			return null;
		}
		Found found = findWithCredentials(userName, type.getName());
		if (found == null) {
			return null;
		}
		for (String stored : found.values) {
			if (StoredCredentialType.SCRAM_SHA_256.equals(type)) {
				ScramCredentials credentials = ScramCredentials.parse(stored);
				if (credentials != null) {
					return new StoredCredential(type, credentials);
				}
			} else {
				return new StoredCredential(type, stored);
			}
		}
		return null;
	}

	private LoginResult proof(ProofCredential credential) throws UserRegistryUnavailableException {
		if (credential.getUser() == null) {
			return LoginResult.refused("no user name");
		}
		StoredCredentialType type = credential.getStoredType();
		Found found = findWithCredentials(credential.getUser(), type.getName());
		if (found == null) {
			return LoginResult.refused("unknown user");
		}
		for (String stored : found.values) {
			Object value = stored;
			if (StoredCredentialType.SCRAM_SHA_256.equals(type)) {
				value = ScramCredentials.parse(stored);
				if (value == null) {
					continue; // not in the SCRAM format; another row may be
				}
			}
			try {
				if (credential.getVerifier().verify(new StoredCredential(type, value))) {
					String mechanism = mechanismFor(type);
					return LoginResult.authenticated((User) found.user, mechanism != null ? mechanism : type.getName());
				}
			} catch (IOException e) {
				return LoginResult.refused("the exchange with the client failed: " + e.getMessage());
			}
		}
		return LoginResult.refused("the proof was not accepted");
	}

	private LoginResult byKey(String type, String lookupKey, String method) throws UserRegistryUnavailableException {
		JdbcEntity user = db.read(con -> {
			try (PreparedStatement ps = con.prepareStatement("SELECT " + ENTITY_COLUMNS
					+ " FROM iam_credential c JOIN iam_active_entity e ON e.id = c.user_id"
					+ " WHERE e.domain_id = ? AND c.credential_type = ? AND c.lookup_key = ? AND " + NOT_EXPIRED)) {
				ps.setString(1, id);
				ps.setString(2, type);
				ps.setString(3, lookupKey);
				try (ResultSet rs = ps.executeQuery()) {
					return rs.next() ? JdbcEntity.from(db, this, con, rs) : null;
				}
			}
		});
		return user == null ? LoginResult.refused("no active user holds it") : LoginResult.authenticated((User) user, method);
	}

	@Override
	public void apply(DomainChanges changes) throws UserRegistryUnavailableException {
		new DomainWriter(db, id).apply(changes);
	}

	@Override
	public boolean equals(Object other) {
		return other instanceof JdbcDomain && ((JdbcDomain) other).id.equals(id);
	}

	@Override
	public int hashCode() {
		return id.hashCode();
	}

	@Override
	public String toString() {
		return name;
	}
}
