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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.PrintWriter;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Logger;

import javax.sql.DataSource;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import us.bringardner.parley.iam.AuthenticationResult;
import us.bringardner.parley.iam.AuthorizationResult;
import us.bringardner.parley.iam.EntityId;
import us.bringardner.parley.iam.ParleyPermission;
import us.bringardner.parley.iam.ParleyPrincipal;
import us.bringardner.parley.iam.UserRegistry;
import us.bringardner.parley.iam.PrincipalChanges;
import us.bringardner.parley.iam.UserRegistry.Kind;
import us.bringardner.parley.iam.permission.BasicParleyPermission;
import us.bringardner.parley.iam.permission.StandardPermissions;
import us.bringardner.parley.iam.Requester;
import us.bringardner.parley.iam.ScramCredentials;
import us.bringardner.parley.iam.StoredCredential;
import us.bringardner.parley.iam.StoredCredentialType;
import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.iam.credential.PasswordCredential;
import us.bringardner.parley.iam.credential.ProofCredential;

/**
 * Tries the UserRegistry over the database registry: what each
 * method returns and does, as the file registry does it. Runs on HSQLDB;
 * -Dparley.iam.test.url=... (and .user, .password, with the driver on the class path) runs it on
 * another empty database instead.
 */
class JdbcUserRegistryTest {

	private static final Requester REQUESTER = Requester.withoutAddress("test");

	private final boolean external = System.getProperty("parley.iam.test.url") != null;
	private final AtomicReference<Boolean> broken = new AtomicReference<>(Boolean.FALSE);
	private Connection con;
	private TestDataSource dataSource;
	private JdbcDomainRegistry registry;
	private JdbcUserRegistry users;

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
			url = "jdbc:hsqldb:mem:apply" + UUID.randomUUID().toString().replace("-", "");
			user = "SA";
			password = "";
		}
		con = DriverManager.getConnection(url, user, password);
		if (external) {
			dropEverything();
		}
		dataSource = new TestDataSource(url, user, password);
		registry = JdbcDomainRegistry.open(dataSource, true);
		update("INSERT INTO iam_domain (id, name, active_key, status_id) VALUES ('d1', 'Example.com', 'example.com', 1)");
		update("INSERT INTO iam_domain_auth_mechanism (domain_id, mechanism) VALUES ('d1', 'plain')");
		update("INSERT INTO iam_domain_auth_mechanism (domain_id, mechanism) VALUES ('d1', 'scram-sha-256')");
		users = new JdbcUserRegistry(registry, "example.com");
		// one user and one group to start from
		PrincipalChanges start = new PrincipalChanges().createUser("Alice").createGroup("staff").addMember("staff", "alice");
		users.apply(UserRegistry.SUPER_USER, start);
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

	private int count(String sql) throws SQLException {
		try (Statement st = con.createStatement(); ResultSet rs = st.executeQuery(sql)) {
			rs.next();
			return rs.getInt(1);
		}
	}

	private String text(String sql) throws SQLException {
		try (Statement st = con.createStatement(); ResultSet rs = st.executeQuery(sql)) {
			return rs.next() ? rs.getString(1) : null;
		}
	}

	private static Requester loggedIn(ParleyPrincipal p) {
		return REQUESTER.loggedIn(AuthenticationResult.authenticated(p, "test"));
	}

	private static BasicParleyPermission perm(String name) {
		return new BasicParleyPermission(name, null);
	}

	@Test
	void principalsAreFoundByNameAndIdWithTheirAttributes() throws Exception {
		ParleyPrincipal alice = users.findPrincipal("ALICE");
		assertEquals("Alice", alice.getName());
		assertEquals(UserRegistry.Kind.USER, alice.getKind());
		assertEquals(alice, users.findPrincipal(alice.getId()));
		assertEquals(alice, users.findUser("alice"));
		assertEquals(UserRegistry.Kind.GROUP, users.findPrincipal("staff").getKind());
		assertEquals(null, users.findUser("staff"));
		assertEquals(null, users.findPrincipal("nobody"));
		users.setAttribute(alice, "mail", "alice@example.com");
		assertEquals("alice@example.com", users.findPrincipal("alice").getAttribute("mail"));
		assertEquals(1, users.findByAttribute("mail", "alice@example.com").size());
		assertEquals(0, users.findByAttribute("mail", "other").size());
		users.setAttribute(alice, "mail", null);
		assertEquals(null, users.findPrincipal("alice").getAttribute("mail"));
	}

	@Test
	void aPasswordLogsInAndIsRemoved() throws Exception {
		ParleyPrincipal alice = users.findPrincipal("alice");
		assertEquals(AuthenticationResult.Status.REFUSED,
				users.authenticate(new PasswordCredential("alice", "secret".toCharArray(), REQUESTER)).getStatus());
		char[] pw = "secret".toCharArray();
		users.setPassword(alice, pw);
		assertEquals('\0', pw[0]);
		AuthenticationResult ok = users.authenticate(new PasswordCredential("ALICE", "secret".toCharArray(), REQUESTER));
		assertEquals(AuthenticationResult.Status.AUTHENTICATED, ok.getStatus());
		assertEquals(alice, ok.getPrincipal());
		assertEquals(AuthenticationResult.Status.REFUSED,
				users.authenticate(new PasswordCredential("alice", "wrong".toCharArray(), REQUESTER)).getStatus());
		assertEquals(AuthenticationResult.Status.REFUSED,
				users.authenticate(new PasswordCredential("nobody", "secret".toCharArray(), REQUESTER)).getStatus());
		assertTrue(users.supports(PasswordCredential.class, null));
		StoredCredential stored = users.findStoredCredential("alice", StoredCredentialType.SCRAM_SHA_256);
		assertTrue(stored.getValue() instanceof ScramCredentials);
		assertEquals(null, users.findStoredCredential("nobody", StoredCredentialType.SCRAM_SHA_256));
		assertTrue(users.removePassword(alice));
		assertFalse(users.removePassword(alice));
		assertEquals(null, users.findStoredCredential("alice", StoredCredentialType.SCRAM_SHA_256));
		assertEquals(AuthenticationResult.Status.REFUSED,
				users.authenticate(new PasswordCredential("alice", "secret".toCharArray(), REQUESTER)).getStatus());
	}

	@Test
	void aProofIsLeftToTheFramework() throws Exception {
		AuthenticationResult r = users.authenticate(new ProofCredential("alice", StoredCredentialType.SCRAM_SHA_256, x -> true, REQUESTER));
		assertEquals(AuthenticationResult.Status.UNSUPPORTED, r.getStatus());
	}

	@Test
	void aSwitchedOffUserCantLogInButCanBeManaged() throws Exception {
		ParleyPrincipal alice = users.findPrincipal("alice");
		ParleyPrincipal staff = users.findPrincipal("staff");
		users.setPassword(alice, "secret".toCharArray());
		users.grant(alice, perm("mail.admin"));
		assertTrue(users.isEnabled(alice));
		users.setEnabled(alice, false);
		assertFalse(users.isEnabled(alice));
		assertEquals(null, users.findPrincipal("alice"));
		assertEquals(AuthenticationResult.Status.REFUSED,
				users.authenticate(new PasswordCredential("alice", "secret".toCharArray(), REQUESTER)).getStatus());
		assertTrue(users.findGroups(alice).isEmpty());
		assertTrue(users.findMembers(staff).isEmpty());
		// to manage, it is still there
		assertEquals(1, users.findDirectGroups(alice).size());
		assertEquals(1, users.findGrants(alice).size());
		assertEquals("alice", users.findPrincipals("al", Kind.USER, 0).get(0).getName().toLowerCase());
		assertFalse(users.checkPermission(loggedIn(alice), perm("mail.admin"), null).isAllowed());
		users.setEnabled(alice, true);
		assertTrue(users.isEnabled(alice));
		assertEquals(1, users.findGroups(users.findPrincipal("alice")).size());
	}

	@Test
	void groupsAndMembersAreListed() throws Exception {
		ParleyPrincipal alice = users.findPrincipal("alice");
		ParleyPrincipal staff = users.findPrincipal("staff");
		ParleyPrincipal bob = users.createUser("bob");
		assertEquals(1, users.findGroups(alice).size());
		assertEquals("staff", users.findGroups(alice).iterator().next().getName());
		assertEquals(1, users.findMembers(staff).size());
		assertFalse(users.addMember(staff, alice));
		assertTrue(users.addMember(staff, bob));
		assertEquals(2, users.findMembers(staff).size());
		assertTrue(users.removeMember(staff, bob));
		assertFalse(users.removeMember(staff, bob));
		assertTrue(users.isEnabled(staff));
		assertTrue(users.findGroups(staff).isEmpty());
		assertThrows(IllegalArgumentException.class, () -> users.addMember(alice, bob));
	}

	@Test
	void namesAreFoundByPrefixSortedAndLimited() throws Exception {
		users.createUser("alan");
		users.createGroup("admins");
		users.createUser("zed");
		List<ParleyPrincipal> all = users.findPrincipals("", Kind.ANY, 0);
		assertEquals(Arrays.asList("admins", "alan", "Alice", "staff", "zed"), names(all));
		assertEquals(Arrays.asList("alan", "Alice"), names(users.findPrincipals("AL", Kind.USER, 0)));
		assertEquals(Arrays.asList("admins", "staff"), names(users.findPrincipals("", Kind.GROUP, 0)));
		assertEquals(Arrays.asList("admins", "alan"), names(users.findPrincipals("", Kind.ANY, 2)));
		assertEquals(0, users.findPrincipals("100%", Kind.ANY, 0).size());
	}

	private static List<String> names(List<ParleyPrincipal> principals) {
		List<String> ret = new java.util.ArrayList<>();
		for (ParleyPrincipal p : principals) {
			ret.add(p.getName());
		}
		return ret;
	}

	@Test
	void creatingAndDeletingFollowTheFileRegistry() throws Exception {
		assertThrows(IllegalArgumentException.class, () -> users.createUser("ALICE"));
		assertThrows(IllegalArgumentException.class, () -> users.createGroup("alice"));
		assertThrows(IllegalArgumentException.class, () -> users.createUser(""));
		ParleyPrincipal bob = users.createUser("bob");
		assertEquals("bob", bob.getName());
		assertTrue(users.deletePrincipal(bob));
		assertFalse(users.deletePrincipal(bob));
		assertEquals(null, users.findPrincipal("bob"));
		assertEquals(0, users.findPrincipals("bob", Kind.ANY, 0).size());
		assertNotEquals(bob.getId(), users.createUser("bob").getId());
	}

	@Test
	void aChangeSetIsAllOrNothingAndWipesNothingOfTheCallers() throws Exception {
		PrincipalChanges changes = new PrincipalChanges().createUser("bob").setPassword("bob", "pw".toCharArray())
				.addMember("staff", "bob").addMember("nogroup", "bob");
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, changes));
		changes.clear();
		assertEquals(null, users.findPrincipal("bob"));
		PrincipalChanges good = new PrincipalChanges().createUser("bob").setPassword("bob", "pw".toCharArray())
				.addMember("staff", "bob").grant("bob", perm("mail.admin")).setAttribute("bob", "mail", "b@x");
		users.apply(UserRegistry.SUPER_USER, good);
		good.clear();
		ParleyPrincipal bob = users.findPrincipal("bob");
		assertEquals(2, users.findMembers(users.findPrincipal("staff")).size());
		assertEquals("b@x", bob.getAttribute("mail"));
		assertEquals(1, users.findGrants(bob).size());
		assertEquals(AuthenticationResult.Status.AUTHENTICATED,
				users.authenticate(new PasswordCredential("bob", "pw".toCharArray(), REQUESTER)).getStatus());
		users.apply(UserRegistry.SUPER_USER, new PrincipalChanges());
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, null));
	}

	@Test
	void grantsAreForTheWholeServerAndUsersInheritTheirGroups() throws Exception {
		ParleyPrincipal alice = users.findPrincipal("alice");
		ParleyPrincipal staff = users.findPrincipal("staff");
		assertTrue(users.supportsGrant(false, false));
		assertTrue(users.supportsGrant(true, false));
		assertFalse(users.supportsGrant(false, true));
		assertThrows(IllegalArgumentException.class,
				() -> users.grant(alice, new BasicParleyPermission("mail.admin", EntityId.random())));
		assertTrue(users.grant(alice, perm("Mail.Read")));
		assertFalse(users.grant(alice, perm("mail.read")));
		assertEquals(1, users.findGrants(alice).size());
		assertTrue(users.checkPermission(loggedIn(alice), perm("mail.read"), null).isAllowed());
		assertFalse(users.checkPermission(loggedIn(alice), perm("mail.write"), null).isAllowed());
		// a permission for one resource is covered by the server-wide one
		assertTrue(users.checkPermission(loggedIn(alice), new BasicParleyPermission("mail.read", EntityId.random()), null)
				.isAllowed());
		// a group's grant reaches its members
		assertTrue(users.grant(staff, perm("mail.write")));
		assertTrue(users.checkPermission(loggedIn(alice), perm("mail.write"), null).isAllowed());
		assertTrue(users.findGrants(alice).stream().noneMatch(p -> p.getName().equals("mail.write")));
		assertTrue(users.revoke(staff, perm("MAIL.WRITE")));
		assertFalse(users.revoke(staff, perm("mail.write")));
		assertFalse(users.checkPermission(loggedIn(alice), perm("mail.write"), null).isAllowed());
		// admin covers everything
		assertTrue(users.grant(alice, perm(StandardPermissions.ADMIN)));
		assertTrue(users.checkPermission(loggedIn(alice), perm("anything"), null).isAllowed());
		assertEquals(AuthorizationResult.Status.DENIED,
				users.checkPermission(REQUESTER, perm("mail.read"), null).getStatus());
	}

	@Test
	void anUnreachableDatabaseIsSaidSo() throws Exception {
		ParleyPrincipal alice = users.findPrincipal("alice");
		broken.set(Boolean.TRUE);
		assertThrows(UserRegistryUnavailableException.class, () -> users.findPrincipal("alice"));
		assertThrows(UserRegistryUnavailableException.class, () -> users.createUser("bob"));
		assertEquals(AuthenticationResult.Status.UNAVAILABLE,
				users.authenticate(new PasswordCredential("alice", "x".toCharArray(), REQUESTER)).getStatus());
		assertEquals(AuthorizationResult.Status.UNAVAILABLE,
				users.checkPermission(loggedIn(alice), perm("mail.read"), null).getStatus());
		broken.set(Boolean.FALSE);
	}

	@Test
	void theSuperUserChangesTheDomainAndIsNeverStored() throws Exception {
		assertTrue(users.canModify(UserRegistry.SUPER_USER));
		assertFalse(users.apply(null, new PrincipalChanges().createUser("nobody")), "null is nobody");
		assertNull(users.findPrincipal("nobody"));
		assertTrue(users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createUser("sue")));
		assertNotNull(users.findPrincipal("sue"));
		assertNull(users.findPrincipal(UserRegistry.SUPER_USER.getName()));
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER,
				new PrincipalChanges().createUser(UserRegistry.SUPER_USER.getName())));
	}

	@Test
	void anAdministratorChangesTheDomain() throws Exception {
		ParleyPrincipal alice = users.findPrincipal("alice");
		assertFalse(users.canModify(alice), "alice holds nothing yet");
		assertTrue(users.grant(alice, perm(StandardPermissions.ADMIN)));
		assertTrue(users.canModify(alice));
		PrincipalChanges changes = new PrincipalChanges().createUser("zoe").setPassword("zoe", "pw".toCharArray());
		assertTrue(users.apply(alice, changes));
		changes.clear();
		assertEquals("zoe", users.findPrincipal("zoe").getName());
	}

	@Test
	void anAdministratorThroughAGroupChangesTheDomain() throws Exception {
		ParleyPrincipal alice = users.findPrincipal("alice");
		ParleyPrincipal group = users.createGroup("ops");
		assertTrue(users.grant(group, perm(StandardPermissions.ADMIN)));
		assertFalse(users.canModify(alice));
		assertTrue(users.addMember(group, alice));
		assertTrue(users.canModify(alice));
	}

	@Test
	void othersAreRefusedAndNothingChanges() throws Exception {
		ParleyPrincipal alice = users.findPrincipal("alice");
		ParleyPrincipal group = users.createGroup("ops");
		users.grant(group, perm(StandardPermissions.ADMIN));
		ParleyPrincipal off = users.createUser("off");
		users.grant(off, perm(StandardPermissions.ADMIN));
		users.setEnabled(off, false);
		ParleyPrincipal stranger = new us.bringardner.parley.iam.principal.BasicParleyPrincipal(
				EntityId.random(), "stranger", false, new java.util.HashMap<>());
		for (ParleyPrincipal asker : new ParleyPrincipal[] { alice, group, off, stranger, null }) {
			assertFalse(users.canModify(asker), String.valueOf(asker));
			assertFalse(users.apply(asker, new PrincipalChanges().createUser("eve")), String.valueOf(asker));
		}
		assertEquals(null, users.findPrincipal("eve"));
	}

	@Test
	void aStepThatCannotWorkChangesNothingForAnAdministrator() throws Exception {
		ParleyPrincipal alice = users.findPrincipal("alice");
		users.grant(alice, perm(StandardPermissions.ADMIN));
		PrincipalChanges changes = new PrincipalChanges().createUser("ann").addMember("nogroup", "ann");
		assertThrows(IllegalArgumentException.class, () -> users.apply(alice, changes));
		assertEquals(null, users.findPrincipal("ann"));
	}

	@Test
	void anUnreachableDatabaseIsSaidSoForChanges() throws Exception {
		ParleyPrincipal alice = users.findPrincipal("alice");
		users.grant(alice, perm(StandardPermissions.ADMIN));
		broken.set(Boolean.TRUE);
		assertThrows(UserRegistryUnavailableException.class, () -> users.canModify(alice));
		assertThrows(UserRegistryUnavailableException.class, () -> users.apply(alice, new PrincipalChanges().createUser("x")));
		broken.set(Boolean.FALSE);
	}

	@Test
	void aMissingDomainIsRefused() throws Exception {
		assertThrows(IllegalArgumentException.class, () -> new JdbcUserRegistry(registry, "nope.example"));
	}
}
