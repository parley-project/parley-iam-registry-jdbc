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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.PrintWriter;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Logger;

import javax.sql.DataSource;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import us.bringardner.parley.iam.Requester;
import us.bringardner.parley.iam.ScramCredentials;
import us.bringardner.parley.iam.StoredCredentialType;
import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.iam.credential.CertificateCredential;
import us.bringardner.parley.iam.credential.PasswordCredential;
import us.bringardner.parley.iam.credential.ProofCredential;
import us.bringardner.parley.iam.credential.TokenCredential;
import us.bringardner.parley.iam.domain.Domain;
import us.bringardner.parley.iam.domain.DomainEntity;
import us.bringardner.parley.iam.domain.Group;
import us.bringardner.parley.iam.domain.LoginResult;
import us.bringardner.parley.iam.domain.LoginResult.Outcome;
import us.bringardner.parley.iam.domain.User;

/**
 * Tries the read side of the registry on a database that has the schema and a few rows written
 * with plain SQL. Runs on HSQLDB; -Dparley.iam.test.url=... (and .user, .password, with the
 * driver on the class path) runs it on another empty database instead.
 */
class JdbcDomainRegistryTest {

	private static final String CERT = "MIICwzCCAaugAwIBAgIIAieAqCRDtrMwDQYJKoZIhvcNAQEMBQAwEDEOMAwG" +
			"A1UEAxMFYWxpY2UwHhcNMjYxMjEwMDIxODAyWhcNMzYxMjA3MDIxODAyWjAQ" +
			"MQ4wDAYDVQQDEwVhbGljZTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoC" +
			"ggEBAJqkM8SXo++YjbkqZA5kolDbQLXzv94Ap/NXJCHwCy71/jqdDQFVhmEa" +
			"8TdpUOyacD0eD2EM+voiH9IIcoibP1iXr+k7iPeiLyAdtnXEuIxbsI0sAdBC" +
			"2UlPCPnr35lAFzUxW4kET4ROAgCOAn+ebBmbYSyDbU6wXeYk9N/DDQ5R7rHa" +
			"njNuyed4Lzrve99P7GyhECBlIjNVhdVe+5/alV624VdZ1a4YeEhRTMQtqEhV" +
			"udW/Yi7mFdMMtQHvNSy6kFZ49bMlsO8ABSQbnBfILIZG15pYC7/xtzkoG6YL" +
			"r3zTJ5xzjieK4cETVdXqaD26G745kxwYqRR2k/j/SfjSrGsCAwEAAaMhMB8w" +
			"HQYDVR0OBBYEFD85/uSdm19kKIw49Xl8hmAk/J/LMA0GCSqGSIb3DQEBDAUA" +
			"A4IBAQAVUwP5OvBzpEozPorxfF6NQ/IMrOV6lnGZNvcp6aOCm8Q3hneRStZ+" +
			"D6/8xiNzhJo6sdnLnWEzifnV9pOuHKNGivOGrJq4oZxjnJvwITBRx22LXZU5" +
			"YseVgT/fPzegr+LlPcjannINHaPqCwIrHHGY9A6ZY8BUK6MY/Htjf9HCkliE" +
			"VmR7WxEDX3BZvxEm8cc2Q8WTm5m9LQDKT7zECRuDeMCjKugR0yEc/1wLXq2v" +
			"7A0CKencprcahiwt6J7ITCmc1KKxXNG2QcGmOaiO9n1QujSNFDxRIWYS4ipt" +
			"QTxv8ymjjIeVbrvSvkdIkgjw6zhqcJXWmkm1Nk05+TBJMiyZ";
	private static final Requester REQUESTER = Requester.withoutAddress("test");

	private final boolean external = System.getProperty("parley.iam.test.url") != null;
	private Connection con;
	private final AtomicReference<Boolean> broken = new AtomicReference<>(Boolean.FALSE);
	private DataSource dataSource;
	private JdbcDomainRegistry registry;
	private Domain domain;

	/** A data source that makes a new connection each time and can be switched to fail. */
	private final class TestDataSource implements DataSource {
		private final String url;
		private final String user;
		private final String password;

		TestDataSource(String url, String user, String password) {
			this.url = url;
			this.user = user;
			this.password = password;
		}

		@Override
		public Connection getConnection() throws SQLException {
			if (broken.get()) {
				throw new SQLException("the database is switched off");
			}
			return DriverManager.getConnection(url, user, password);
		}

		@Override
		public Connection getConnection(String u, String p) throws SQLException {
			return getConnection();
		}

		@Override
		public PrintWriter getLogWriter() {
			return null;
		}

		@Override
		public void setLogWriter(PrintWriter out) {
		}

		@Override
		public void setLoginTimeout(int seconds) {
		}

		@Override
		public int getLoginTimeout() {
			return 0;
		}

		@Override
		public Logger getParentLogger() {
			return Logger.getGlobal();
		}

		@Override
		public <T> T unwrap(Class<T> iface) throws SQLException {
			throw new SQLException("not a wrapper");
		}

		@Override
		public boolean isWrapperFor(Class<?> iface) {
			return false;
		}
	}

	@BeforeEach
	void open() throws Exception {
		String url;
		String user;
		String password;
		if (external) {
			url = System.getProperty("parley.iam.test.url");
			user = System.getProperty("parley.iam.test.user", "");
			password = System.getProperty("parley.iam.test.password", "");
		} else {
			url = "jdbc:hsqldb:mem:iam" + UUID.randomUUID().toString().replace("-", "");
			user = "SA";
			password = "";
		}
		con = DriverManager.getConnection(url, user, password);
		if (external) {
			dropEverything();
		}
		dataSource = new TestDataSource(url, user, password);
		registry = JdbcDomainRegistry.open(dataSource, true);
		seed();
		domain = registry.findDomain("example.com").get();
	}

	@AfterEach
	void close() throws SQLException {
		if (!external) {
			update("SHUTDOWN");
		}
		con.close();
	}

	private void update(String sql) throws SQLException {
		try (Statement st = con.createStatement()) {
			st.executeUpdate(sql);
		}
	}

	private void dropEverything() {
		String[] drops = { "VIEW iam_active_entity", "TABLE iam_grant", "TABLE iam_attribute", "TABLE iam_credential",
				"TABLE iam_membership", "TABLE iam_entity", "TABLE iam_domain_auth_mechanism", "TABLE iam_domain",
				"TABLE iam_status", "TABLE iam_schema_version" };
		for (String d : drops) {
			try {
				update("DROP " + d);
			} catch (SQLException e) {
				// not there
			}
		}
	}

	private void entity(String id, String domainId, String kind, String name, boolean active, int status) throws SQLException {
		update("INSERT INTO iam_entity (id, domain_id, kind, name, name_key, active_key, status_id) VALUES ('" + id + "', '"
				+ domainId + "', '" + kind + "', '" + name + "', '" + name.toLowerCase() + "', "
				+ (active ? "'" + name.toLowerCase() + "'" : "NULL") + ", " + status + ")");
	}

	private void credential(String id, String user, String type, String value, String lookupKey, String expires) throws SQLException {
		update("INSERT INTO iam_credential (id, user_id, credential_type, credential_value, lookup_key, created, expires) VALUES ('"
				+ id + "', '" + user + "', '" + type + "', '" + value + "', "
				+ (lookupKey == null ? "NULL" : "'" + lookupKey + "'") + ", CURRENT_TIMESTAMP, "
				+ (expires == null ? "NULL" : expires) + ")");
	}

	/** Example.com with Alice (active), Bob (inactive), the staff group and the wheel group. */
	private void seed() throws Exception {
		update("INSERT INTO iam_domain (id, name, active_key, status_id) VALUES ('d1', 'Example.com', 'example.com', 1)");
		update("INSERT INTO iam_domain (id, name, active_key, status_id) VALUES ('d2', 'Dormant.org', 'dormant.org', 2)");
		update("INSERT INTO iam_domain_auth_mechanism (domain_id, mechanism) VALUES ('d1', 'plain')");
		update("INSERT INTO iam_domain_auth_mechanism (domain_id, mechanism) VALUES ('d1', 'scram-sha-256')");
		update("INSERT INTO iam_domain_auth_mechanism (domain_id, mechanism) VALUES ('d1', 'publickey')");
		entity("u1", "d1", "user", "Alice", true, 1);
		entity("u2", "d1", "user", "Bob", true, 2);
		entity("g1", "d1", "group", "staff", true, 1);
		entity("g2", "d1", "group", "wheel", true, 1);
		entity("u3", "d2", "user", "Carol", true, 1);
		update("INSERT INTO iam_membership (domain_id, user_id, group_id) VALUES ('d1', 'u1', 'g1')");
		update("INSERT INTO iam_membership (domain_id, user_id, group_id) VALUES ('d1', 'u1', 'g2')");
		update("INSERT INTO iam_membership (domain_id, user_id, group_id) VALUES ('d1', 'u2', 'g1')");
		update("INSERT INTO iam_attribute (entity_id, name, attribute_value) VALUES ('u1', 'uid', '1000')");
		update("INSERT INTO iam_attribute (entity_id, name, attribute_value) VALUES ('u1', 'primary_group', 'g1')");
		update("INSERT INTO iam_attribute (entity_id, name, attribute_value) VALUES ('g1', 'gid', '1000')");
		update("INSERT INTO iam_grant (entity_id, permission) VALUES ('g1', 'shell')");
		update("INSERT INTO iam_grant (entity_id, permission) VALUES ('u1', 'ADMIN')");
		credential("c1", "u1", "scram-sha-256", ScramPassword.create("s3cret".toCharArray()).format(), null, null);
		credential("c2", "u2", "scram-sha-256", ScramPassword.create("bobpw".toCharArray()).format(), null, null);
	}

	private static PasswordCredential password(String user, String secret) {
		return new PasswordCredential(user, secret.toCharArray(), REQUESTER);
	}

	@Test
	void openMakesTheSchemaAndListsTheActiveDomains() throws Exception {
		List<Domain> domains = registry.getDomains();
		assertEquals(1, domains.size());
		assertEquals("Example.com", domains.get(0).getName());
		assertTrue(domains.get(0).getStatus().isActive());
	}

	@Test
	void openWithoutUpgradeFailsOnAnEmptyDatabase() throws Exception {
		String url = "jdbc:hsqldb:mem:empty" + UUID.randomUUID().toString().replace("-", "");
		DataSource empty = new TestDataSource(url, "SA", "");
		try (Connection keep = DriverManager.getConnection(url, "SA", "")) {
			UserRegistryUnavailableException e = assertThrows(UserRegistryUnavailableException.class,
					() -> JdbcDomainRegistry.open(empty, false));
			assertTrue(e.getCause() instanceof SQLException);
			try (Statement st = keep.createStatement()) {
				st.executeUpdate("SHUTDOWN");
			}
		}
	}

	@Test
	void anOpenOnAFinishedSchemaChangesNothing() throws Exception {
		JdbcDomainRegistry again = JdbcDomainRegistry.open(dataSource, true);
		assertEquals(1, again.getDomains().size());
		assertTrue(JdbcDomainRegistry.open(dataSource, false).findDomain("EXAMPLE.COM").isPresent());
	}

	@Test
	void aDomainIsFoundWithoutRegardToCaseAndAnInactiveOneIsNot() throws Exception {
		assertEquals("Example.com", registry.findDomain("eXaMpLe.CoM").get().getName());
		assertFalse(registry.findDomain("dormant.org").isPresent());
		assertFalse(registry.findDomain("nowhere.net").isPresent());
	}

	@Test
	void usersAndGroupsAreFoundByNameWithoutRegardToCase() throws Exception {
		Optional<User> alice = domain.findUser("aLiCe");
		assertTrue(alice.isPresent());
		assertEquals("Alice", alice.get().getName());
		assertEquals("u1", alice.get().getId());
		assertEquals(domain, alice.get().getDomain());
		assertTrue(alice.get().getStatus().isActive());
		assertEquals("staff", domain.findGroup("STAFF").get().getName());
		assertFalse(domain.findUser("staff").isPresent());
		assertFalse(domain.findGroup("alice").isPresent());
	}

	@Test
	void inactiveUsersAreHiddenFromLookupsAndLists() throws Exception {
		assertFalse(domain.findUser("bob").isPresent());
		assertEquals(1, domain.getUsers().size());
		assertEquals("Alice", domain.getUsers().get(0).getName());
		assertEquals(2, domain.getGroups().size());
	}

	@Test
	void aDomainThatIsNotActiveHidesItsUsers() throws Exception {
		update("UPDATE iam_domain SET status_id = 2, active_key = NULL WHERE id = 'd1'");
		assertFalse(domain.findUser("alice").isPresent());
		assertTrue(domain.getUsers().isEmpty());
		assertEquals(Outcome.REFUSED, domain.authenticate(password("alice", "s3cret")).getOutcome());
		assertFalse(registry.findDomain("example.com").isPresent());
	}

	@Test
	void aDeletedNameCanBeUsedAgain() throws Exception {
		entity("u9", "d1", "user", "Dave", false, 3);
		entity("u10", "d1", "user", "Dave", true, 1);
		assertEquals("u10", domain.findUser("dave").get().getId());
		entity("u11", "d1", "user", "Erin", false, 3);
		assertFalse(domain.findUser("erin").isPresent());
	}

	@Test
	void membershipReadsBothWaysAndHidesInactiveMembers() throws Exception {
		User alice = domain.findUser("alice").get();
		assertEquals(2, alice.getGroups().size());
		Group staff = domain.findGroup("staff").get();
		assertEquals(1, staff.getMembers().size());
		assertTrue(staff.getMembers().contains(alice));
		assertTrue(domain.findGroup("wheel").get().getMembers().contains(alice));
	}

	@Test
	void theAttributesAndThePrimaryGroupAreRows() throws Exception {
		User alice = domain.findUser("alice").get();
		assertEquals("1000", alice.getAttributes().get("uid"));
		assertEquals("g1", alice.getAttributes().get(User.PRIMARY_GROUP_ATTRIBUTE));
		assertEquals("staff", alice.getPrimaryGroup().get().getName());
		update("UPDATE iam_attribute SET attribute_value = 'gone' WHERE name = 'primary_group'");
		assertFalse(alice.getPrimaryGroup().isPresent());
		update("DELETE FROM iam_attribute WHERE name = 'primary_group'");
		assertFalse(alice.getPrimaryGroup().isPresent());
	}

	@Test
	void findByAttributeAnswersForUsersAndGroups() throws Exception {
		List<DomainEntity> users = domain.findByAttribute("uid", "1000");
		assertEquals(1, users.size());
		assertEquals("Alice", users.get(0).getName());
		assertTrue(users.get(0) instanceof User);
		List<DomainEntity> groups = domain.findByAttribute("gid", "1000");
		assertEquals(1, groups.size());
		assertTrue(groups.get(0) instanceof Group);
		assertTrue(domain.findByAttribute("uid", "7").isEmpty());
		assertTrue(domain.findByAttribute("nothing", "1000").isEmpty());
	}

	@Test
	void grantsCountFromTheUserAndFromItsGroups() throws Exception {
		User alice = domain.findUser("alice").get();
		assertEquals(Collections.singleton("ADMIN"), alice.getPermissions());
		assertEquals(Collections.singleton("shell"), domain.findGroup("staff").get().getPermissions());
		assertTrue(alice.isPermitted("SHELL"));
		assertTrue(alice.isPermitted("admin"));
		assertFalse(alice.isPermitted("forward"));
	}

	@Test
	void theDomainListsItsMechanismsAndSaysWhatItSupports() {
		assertEquals("[plain, publickey, scram-sha-256]", domain.getAuthenticationMechanisms().toString());
		assertTrue(domain.supports(PasswordCredential.class, null));
		assertTrue(domain.supports(ProofCredential.class, StoredCredentialType.SCRAM_SHA_256));
		assertTrue(domain.supports(ProofCredential.class, StoredCredentialType.SSH_PUBLIC_KEYS));
		assertFalse(domain.supports(ProofCredential.class, StoredCredentialType.SCRAM_SHA_1));
		assertFalse(domain.supports(ProofCredential.class, StoredCredentialType.PLAIN_TEXT));
		assertFalse(domain.supports(TokenCredential.class, null));
		assertFalse(domain.supports(CertificateCredential.class, null));
	}

	@Test
	void aGoodPasswordLogsTheUserIn() {
		LoginResult result = domain.authenticate(password("ALICE", "s3cret"));
		assertEquals(Outcome.AUTHENTICATED, result.getOutcome());
		assertEquals("Alice", result.getUser().getName());
		assertEquals("password", result.getMethod());
	}

	@Test
	void aWrongPasswordAnUnknownUserAndAnInactiveUserAreRefused() {
		assertEquals(Outcome.REFUSED, domain.authenticate(password("alice", "nope")).getOutcome());
		assertEquals(Outcome.REFUSED, domain.authenticate(password("zed", "s3cret")).getOutcome());
		assertEquals(Outcome.REFUSED, domain.authenticate(password("bob", "bobpw")).getOutcome());
		assertNull(domain.authenticate(password("alice", "nope")).getUser());
	}

	@Test
	void anExpiredPasswordIsIgnored() throws Exception {
		update("UPDATE iam_credential SET expires = TIMESTAMP '2000-01-01 00:00:00' WHERE id = 'c1'");
		assertEquals(Outcome.REFUSED, domain.authenticate(password("alice", "s3cret")).getOutcome());
	}

	@Test
	void theProtocolsOwnCheckGetsEachStoredValueOfTheTypeItAskedFor() throws Exception {
		credential("k1", "u1", "ssh-public-keys", "ssh-ed25519 AAAA-one", null, null);
		credential("k2", "u1", "ssh-public-keys", "ssh-ed25519 AAAA-two", null, null);
		credential("k3", "u1", "ssh-public-keys", "ssh-ed25519 AAAA-old", null, "TIMESTAMP '2000-01-01 00:00:00'");
		List<String> seen = new java.util.ArrayList<>();
		ProofCredential offered = new ProofCredential("alice", StoredCredentialType.SSH_PUBLIC_KEYS, stored -> {
			assertEquals(StoredCredentialType.SSH_PUBLIC_KEYS, stored.getType());
			seen.add((String) stored.getValue());
			return "ssh-ed25519 AAAA-two".equals(stored.getValue());
		}, REQUESTER);
		LoginResult result = domain.authenticate(offered);
		assertEquals(Outcome.AUTHENTICATED, result.getOutcome());
		assertEquals("publickey", result.getMethod());
		assertEquals(Arrays.asList("ssh-ed25519 AAAA-one", "ssh-ed25519 AAAA-two"), seen);
		assertEquals(Outcome.REFUSED, domain.authenticate(
				new ProofCredential("alice", StoredCredentialType.SSH_PUBLIC_KEYS, stored -> false, REQUESTER)).getOutcome());
		update("DELETE FROM iam_credential WHERE user_id = 'u1' AND credential_type = 'scram-sha-256'");
		assertEquals(Outcome.REFUSED, domain.authenticate(
				new ProofCredential("alice", StoredCredentialType.SCRAM_SHA_256, stored -> true, REQUESTER)).getOutcome(),
				"a user with no value of the type asked for is refused");
	}

	@Test
	void aScramValueReachesTheCheckAsScramCredentials() throws Exception {
		update("DELETE FROM iam_credential WHERE user_id = 'u1'");
		ScramCredentials scram = new ScramCredentials(new byte[] { 1, 2, 3, 4 }, 4096, new byte[] { 5, 6, 7 }, new byte[] { 8, 9, 10 });
		credential("s0", "u1", "scram-sha-256", "not a scram value", null, null);
		credential("s1", "u1", "scram-sha-256", scram.format(), null, null);
		List<Object> seen = new java.util.ArrayList<>();
		ProofCredential offered = new ProofCredential("alice", StoredCredentialType.SCRAM_SHA_256, stored -> {
			seen.add(stored.getValue());
			return stored.getValue() instanceof ScramCredentials
					&& ((ScramCredentials) stored.getValue()).format().equals(scram.format());
		}, REQUESTER);
		LoginResult result = domain.authenticate(offered);
		assertEquals(Outcome.AUTHENTICATED, result.getOutcome());
		assertEquals("scram-sha-256", result.getMethod());
		assertEquals(1, seen.size(), "the row that is not in the SCRAM format is skipped");
		assertTrue(seen.get(0) instanceof ScramCredentials);
	}

	@Test
	void aProofCheckThatCanNotReachTheClientRefusesTheLogin() throws Exception {
		credential("k1", "u1", "ssh-public-keys", "key", null, null);
		ProofCredential broken = new ProofCredential("alice", StoredCredentialType.SSH_PUBLIC_KEYS, stored -> {
			throw new IOException("client went away");
		}, REQUESTER);
		assertEquals(Outcome.REFUSED, domain.authenticate(broken).getOutcome());
	}

	@Test
	void theProtocolsCheckRunsWithNoConnectionHeld() throws Exception {
		credential("k1", "u1", "ssh-public-keys", "key", null, null);
		// the check uses the registry itself and the database is a single connection at a time per call
		ProofCredential reentrant = new ProofCredential("alice", StoredCredentialType.SSH_PUBLIC_KEYS, stored -> {
			try {
				return domain.findUser("alice").isPresent();
			} catch (UserRegistryUnavailableException e) {
				throw new IOException(e);
			}
		}, REQUESTER);
		assertEquals(Outcome.AUTHENTICATED, domain.authenticate(reentrant).getOutcome());
	}

	@Test
	void aTokenNamesItsUserByItsHash() throws Exception {
		credential("t1", "u1", "token", LookupKeys.token("tok-123"), LookupKeys.token("tok-123"), null);
		LoginResult result = domain.authenticate(new TokenCredential("tok-123", REQUESTER));
		assertEquals(Outcome.AUTHENTICATED, result.getOutcome());
		assertEquals("Alice", result.getUser().getName());
		assertEquals(Outcome.REFUSED, domain.authenticate(new TokenCredential("tok-999", REQUESTER)).getOutcome());
		credential("t2", "u2", "token", LookupKeys.token("bob-token"), LookupKeys.token("bob-token"), null);
		assertEquals(Outcome.REFUSED, domain.authenticate(new TokenCredential("bob-token", REQUESTER)).getOutcome());
	}

	@Test
	void aCertificateNamesItsUserByItsFingerprint() throws Exception {
		Certificate cert = CertificateFactory.getInstance("X.509")
				.generateCertificate(new ByteArrayInputStream(Base64.getDecoder().decode(CERT)));
		credential("x1", "u1", "certificate", LookupKeys.certificate(cert), LookupKeys.certificate(cert), null);
		LoginResult result = domain.authenticate(new CertificateCredential(new Certificate[] { cert }, REQUESTER));
		assertEquals(Outcome.AUTHENTICATED, result.getOutcome());
		assertEquals("Alice", result.getUser().getName());
		assertEquals(Outcome.REFUSED, domain.authenticate(new CertificateCredential(new Certificate[0], REQUESTER)).getOutcome());
	}

	@Test
	void aDatabaseThatCanNotBeReachedIsUnavailableNotRefused() throws Exception {
		User alice = domain.findUser("alice").get();
		broken.set(Boolean.TRUE);
		assertEquals(Outcome.UNAVAILABLE, domain.authenticate(password("alice", "s3cret")).getOutcome());
		assertThrows(UserRegistryUnavailableException.class, () -> registry.getDomains());
		assertThrows(UserRegistryUnavailableException.class, () -> domain.findUser("alice"));
		assertThrows(UserRegistryUnavailableException.class, alice::getGroups);
		assertTrue(domain.getAuthenticationMechanisms().isEmpty());
		assertFalse(domain.supports(PasswordCredential.class, null));
		broken.set(Boolean.FALSE);
		assertEquals(Outcome.AUTHENTICATED, domain.authenticate(password("alice", "s3cret")).getOutcome());
	}

	@Test
	void aPasswordIsCheckedThroughItsScramValue() {
		char[] pw = "pw".toCharArray();
		ScramCredentials one = ScramPassword.create(pw);
		ScramCredentials two = ScramPassword.create(pw);
		assertNotEquals(one.format(), two.format(), "each value has its own salt");
		assertEquals(ScramPassword.DEFAULT_ITERATIONS, one.getIterations());
		assertTrue(ScramPassword.verify("pw".toCharArray(), one));
		assertFalse(ScramPassword.verify("PW".toCharArray(), one));
		assertFalse(ScramPassword.verify(null, one));
		assertFalse(ScramPassword.verify("pw".toCharArray(), null));
	}

	@Test
	void aScramValueIsTheOneParleyNetMakes() {
		// made by ScramMechanism.SHA_256.deriveCredentials("pencil", salt 1..16, 4096) in parley-net
		byte[] salt = new byte[16];
		for (int i = 0; i < salt.length; i++) {
			salt[i] = (byte) (i + 1);
		}
		String expected = "4096:AQIDBAUGBwgJCgsMDQ4PEA==:B9Mb8TSkDsvpddTD0BDmSDpJAo08+gvK8zcSCGRjCZw=:0z4kjgndRyJQnA93HtYE376F1vMDI59QM1nDcPyu8Rw=";
		assertEquals(expected, ScramPassword.derive("pencil".toCharArray(), salt, 4096).format());
		assertTrue(ScramPassword.verify("pencil".toCharArray(), ScramCredentials.parse(expected)));
		assertFalse(ScramPassword.verify("pencil2".toCharArray(), ScramCredentials.parse(expected)));
	}
}
