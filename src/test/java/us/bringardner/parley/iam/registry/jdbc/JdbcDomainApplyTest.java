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

import us.bringardner.parley.iam.Requester;
import us.bringardner.parley.iam.ScramCredentials;
import us.bringardner.parley.iam.StoredCredentialType;
import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.iam.credential.PasswordCredential;
import us.bringardner.parley.iam.credential.ProofCredential;
import us.bringardner.parley.iam.domain.Domain;
import us.bringardner.parley.iam.domain.DomainChanges;
import us.bringardner.parley.iam.domain.Group;
import us.bringardner.parley.iam.domain.LoginResult;
import us.bringardner.parley.iam.domain.LoginResult.Outcome;
import us.bringardner.parley.iam.domain.User;

/**
 * Tries Domain.apply on a database that has the schema: the steps of DomainChanges, what they
 * write, and that a change set is stored whole or not at all. Runs on HSQLDB;
 * -Dparley.iam.test.url=... (and .user, .password, with the driver on the class path) runs it on
 * another empty database instead.
 */
class JdbcDomainApplyTest {

	private static final Requester REQUESTER = Requester.withoutAddress("test");

	private final boolean external = System.getProperty("parley.iam.test.url") != null;
	private final AtomicReference<Boolean> broken = new AtomicReference<>(Boolean.FALSE);
	private Connection con;
	private TestDataSource dataSource;
	private JdbcDomainRegistry registry;
	private Domain domain;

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
		domain = registry.findDomain("example.com").get();
		// one user and one group to start from
		DomainChanges start = new DomainChanges().createUser("Alice").createGroup("staff").addMember("staff", "alice");
		domain.apply(start);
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

	private void apply(DomainChanges changes) throws UserRegistryUnavailableException {
		try {
			domain.apply(changes);
		} finally {
			changes.clear();
		}
	}

	private User user(String name) throws Exception {
		return domain.findUser(name).get();
	}

	private LoginResult login(String user, String password) {
		return domain.authenticate(new PasswordCredential(user, password.toCharArray(), REQUESTER));
	}

	@Test
	void oneChangeSetMakesAUserWithEverythingTheMailAdminGivesIt() throws Exception {
		apply(new DomainChanges().createUser("Tony").setPassword("tony", "s3cret".toCharArray())
				.setAttribute("tony", "maildrop", "example.com/tony").setAttribute("tony", "userRoot", "/ftp/tony")
				.grant("tony", "shell").grant("tony", "ADMIN").createGroup("Sales").addMember("sales", "TONY")
				.setEnabled("tony", true));
		User tony = user("TONY");
		assertEquals("Tony", tony.getName());
		assertTrue(tony.getStatus().isActive());
		Map<String, String> attributes = tony.getAttributes();
		assertEquals("example.com/tony", attributes.get("maildrop"));
		assertEquals("/ftp/tony", attributes.get("userRoot"));
		assertTrue(tony.getPermissions().contains("shell"));
		assertTrue(tony.isPermitted("admin"));
		assertEquals(1, tony.getGroups().size());
		assertEquals("Sales", tony.getGroups().iterator().next().getName());
		assertEquals(1, domain.findGroup("sales").get().getMembers().size());
		assertEquals(Outcome.AUTHENTICATED, login("tony", "s3cret").getOutcome());
	}

	@Test
	void aStepThatCantWorkStoresNothingOfTheChangeSet() throws Exception {
		IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
				() -> apply(new DomainChanges().createUser("zed").grant("zed", "shell").addMember("nogroup", "zed")));
		assertTrue(e.getMessage().contains("No group nogroup"), e.getMessage());
		assertTrue(e.getMessage().startsWith("ADD_MEMBER"), "the message says which step failed: " + e.getMessage());
		assertFalse(domain.findUser("zed").isPresent());
		assertEquals(0, count("SELECT COUNT(*) FROM iam_entity WHERE name_key = 'zed'"));
		assertEquals(0, count("SELECT COUNT(*) FROM iam_grant g JOIN iam_entity e ON e.id = g.entity_id WHERE e.name_key = 'zed'"));
	}

	@Test
	void aNameInUseIsRefusedWhateverTheCaseOrKind() throws Exception {
		assertThrows(IllegalArgumentException.class, () -> apply(new DomainChanges().createUser("ALICE")));
		assertThrows(IllegalArgumentException.class, () -> apply(new DomainChanges().createGroup("alice")));
		assertThrows(IllegalArgumentException.class, () -> apply(new DomainChanges().createUser("Staff")));
		assertEquals(2, count("SELECT COUNT(*) FROM iam_entity"));
	}

	@Test
	void stepsOnSomethingThatIsNotThereAreRefused() throws Exception {
		assertThrows(IllegalArgumentException.class, () -> apply(new DomainChanges().setAttribute("nobody", "a", "b")));
		assertThrows(IllegalArgumentException.class, () -> apply(new DomainChanges().setPassword("nobody", "x".toCharArray())));
		assertThrows(IllegalArgumentException.class, () -> apply(new DomainChanges().setEnabled("nobody", false)));
		assertThrows(IllegalArgumentException.class, () -> apply(new DomainChanges().grant("nobody", "shell")));
		assertThrows(IllegalArgumentException.class, () -> apply(new DomainChanges().addMember("staff", "nobody")));
		assertThrows(IllegalArgumentException.class, () -> apply(new DomainChanges().addMember("alice", "alice")));
		assertThrows(IllegalArgumentException.class, () -> apply(new DomainChanges().addMember("staff", "staff")));
		assertThrows(IllegalArgumentException.class, () -> apply(new DomainChanges().setPassword("staff", "x".toCharArray())));
	}

	@Test
	void stepsThatFindNothingToChangeAreNotErrors() throws Exception {
		apply(new DomainChanges().delete("nobody").revoke("alice", "shell").removeMember("staff", "alice")
				.removeMember("staff", "alice").addMember("staff", "alice").addMember("staff", "alice")
				.setAttribute("alice", "missing", null).removePassword("alice").setEnabled("alice", true));
		assertEquals(1, count("SELECT COUNT(*) FROM iam_membership"));
		apply(new DomainChanges());
	}

	@Test
	void deleteOnlySetsTheStatusAndTheNameCanBeUsedAgain() throws Exception {
		apply(new DomainChanges().setAttribute("alice", "uid", "1000").grant("alice", "shell")
				.setPassword("alice", "pw".toCharArray()));
		String oldId = user("alice").getId();
		apply(new DomainChanges().delete("Alice"));
		assertFalse(domain.findUser("alice").isPresent());
		assertEquals("deleted", text("SELECT s.name FROM iam_entity e JOIN iam_status s ON s.id = e.status_id WHERE e.id = '" + oldId + "'"));
		assertEquals(1, count("SELECT COUNT(*) FROM iam_entity WHERE id = '" + oldId + "' AND active_key IS NULL"));
		assertEquals(1, count("SELECT COUNT(*) FROM iam_attribute WHERE entity_id = '" + oldId + "'"));
		assertEquals(1, count("SELECT COUNT(*) FROM iam_grant WHERE entity_id = '" + oldId + "'"));
		assertEquals(1, count("SELECT COUNT(*) FROM iam_credential WHERE user_id = '" + oldId + "'"));
		assertEquals(1, count("SELECT COUNT(*) FROM iam_membership WHERE user_id = '" + oldId + "'"));
		assertEquals(Outcome.REFUSED, login("alice", "pw").getOutcome());
		apply(new DomainChanges().delete("alice")); // again: nothing to do
		apply(new DomainChanges().createUser("alice"));
		assertNotEquals(oldId, user("alice").getId(), "a reused name is a new record (decision 30)");
		assertTrue(user("alice").getAttributes().isEmpty());
		assertTrue(user("alice").getGroups().isEmpty());
	}

	@Test
	void aUserTurnedOffIsHiddenButCanBeChangedAndTurnedOn() throws Exception {
		apply(new DomainChanges().setPassword("alice", "pw".toCharArray()).setEnabled("alice", false));
		assertFalse(domain.findUser("alice").isPresent());
		assertEquals(Outcome.REFUSED, login("alice", "pw").getOutcome());
		apply(new DomainChanges().addMember("staff", "alice").setAttribute("alice", "maildrop", "x").grant("alice", "shell"));
		apply(new DomainChanges().setEnabled("alice", true));
		assertEquals(Outcome.AUTHENTICATED, login("alice", "pw").getOutcome());
		assertEquals("x", user("alice").getAttributes().get("maildrop"));
		// a locked user is made active by turning it on
		update("UPDATE iam_entity SET status_id = 4 WHERE name_key = 'alice'");
		assertFalse(domain.findUser("alice").isPresent());
		apply(new DomainChanges().setEnabled("alice", true));
		assertTrue(domain.findUser("alice").isPresent());
	}

	@Test
	void attributesAreSetReplacedAndRemoved() throws Exception {
		apply(new DomainChanges().setAttribute("alice", "uid", "1000").setAttribute("staff", "gid", "20"));
		assertEquals("1000", user("alice").getAttributes().get("uid"));
		apply(new DomainChanges().setAttribute("alice", "uid", "1001"));
		assertEquals("1001", user("alice").getAttributes().get("uid"));
		assertEquals(1, domain.findByAttribute("uid", "1001").size());
		assertEquals(1, domain.findByAttribute("gid", "20").size());
		apply(new DomainChanges().setAttribute("alice", "uid", null));
		assertFalse(user("alice").getAttributes().containsKey("uid"));
		assertThrows(IllegalArgumentException.class, () -> apply(new DomainChanges().setAttribute("alice", "a", repeat('x', 4001))));
	}

	@Test
	void attributesTakeALongAliasNameAndALongValue() throws Exception {
		// an alias is alias.<address>: the longest address is 254 characters
		String alias = "alias." + repeat('a', 64) + "@" + repeat('b', 189);
		String value = repeat('v', 4000);
		apply(new DomainChanges().setAttribute("alice", alias, "true").setAttribute("alice", "big", value));
		assertEquals("true", user("alice").getAttributes().get(alias));
		assertEquals(value, user("alice").getAttributes().get("big"));
		assertEquals(1, domain.findByAttribute(alias, "true").size());
		assertEquals(1, domain.findByAttribute("big", value).size());
		apply(new DomainChanges().setAttribute("alice", alias, null).setAttribute("alice", "big", null));
		assertTrue(user("alice").getAttributes().isEmpty());
		assertEquals(320, DomainWriter.MAX_ATTRIBUTE_NAME);
		assertThrows(IllegalArgumentException.class, () -> apply(new DomainChanges().setAttribute("alice", repeat('n', 321), "x")));
		apply(new DomainChanges().setAttribute("alice", repeat('n', 320), "x"));
		assertEquals("x", user("alice").getAttributes().get(repeat('n', 320)));
	}

	private static String repeat(char c, int count) {
		return new String(new char[count]).replace('\0', c);
	}

	@Test
	void aPrimaryGroupIsAGroupTheUserIsIn() throws Exception {
		apply(new DomainChanges().createGroup("wheel").setAttribute("alice", "primary_group", "STAFF"));
		User alice = user("alice");
		assertEquals("staff", alice.getPrimaryGroup().get().getName());
		assertEquals(domain.findGroup("staff").get().getId(), alice.getAttributes().get("primary_group"));
		assertThrows(IllegalArgumentException.class, () -> apply(new DomainChanges().setAttribute("alice", "primary_group", "wheel")));
		assertThrows(IllegalArgumentException.class, () -> apply(new DomainChanges().setAttribute("alice", "primary_group", "nogroup")));
		assertThrows(IllegalArgumentException.class, () -> apply(new DomainChanges().setAttribute("staff", "primary_group", "staff")));
		assertEquals("staff", user("alice").getPrimaryGroup().get().getName());
		apply(new DomainChanges().removeMember("staff", "alice"));
		assertFalse(user("alice").getPrimaryGroup().isPresent(), "leaving the group takes the primary group away");
		assertFalse(user("alice").getAttributes().containsKey("primary_group"));
		apply(new DomainChanges().addMember("wheel", "alice").setAttribute("alice", "primary_group", "wheel")
				.setAttribute("alice", "primary_group", null));
		assertFalse(user("alice").getPrimaryGroup().isPresent());
	}

	@Test
	void grantsAreAddedOnceAndRevokedWhateverTheCase() throws Exception {
		apply(new DomainChanges().grant("alice", "shell").grant("alice", "SHELL").grant("staff", "exec"));
		assertEquals(1, count("SELECT COUNT(*) FROM iam_grant g JOIN iam_entity e ON e.id = g.entity_id WHERE e.name_key = 'alice'"));
		assertTrue(user("alice").isPermitted("shell"));
		assertTrue(user("alice").isPermitted("exec"), "through the group");
		apply(new DomainChanges().revoke("alice", "Shell").revoke("staff", "exec"));
		assertFalse(user("alice").isPermitted("shell"));
		assertFalse(user("alice").isPermitted("exec"));
	}

	@Test
	void aPasswordIsOneScramRowThatChecksPlainAndScramLogins() throws Exception {
		apply(new DomainChanges().setPassword("alice", "first".toCharArray()));
		assertEquals(1, count("SELECT COUNT(*) FROM iam_credential WHERE credential_type = 'scram-sha-256'"));
		assertEquals(1, count("SELECT COUNT(*) FROM iam_credential"));
		assertEquals(Outcome.AUTHENTICATED, login("alice", "first").getOutcome());
		ScramCredentials[] seen = new ScramCredentials[1];
		LoginResult scram = domain.authenticate(new ProofCredential("alice", StoredCredentialType.SCRAM_SHA_256, stored -> {
			seen[0] = (ScramCredentials) stored.getValue();
			return ScramPassword.verify("first".toCharArray(), seen[0]);
		}, REQUESTER));
		assertEquals(Outcome.AUTHENTICATED, scram.getOutcome());
		assertEquals("scram-sha-256", scram.getMethod());

		apply(new DomainChanges().setPassword("alice", "second".toCharArray()));
		assertEquals(1, count("SELECT COUNT(*) FROM iam_credential"), "the new password replaces the old");
		assertEquals(Outcome.REFUSED, login("alice", "first").getOutcome());
		assertEquals(Outcome.AUTHENTICATED, login("alice", "second").getOutcome());

		apply(new DomainChanges().removePassword("alice"));
		assertEquals(0, count("SELECT COUNT(*) FROM iam_credential"));
		assertEquals(Outcome.REFUSED, login("alice", "second").getOutcome());
	}

	@Test
	void aNewPasswordValueHasTheRegistrysIterationCountAndAnOldOneKeepsItsOwn() throws Exception {
		apply(new DomainChanges().setPassword("alice", "first".toCharArray()));
		assertTrue(text("SELECT credential_value FROM iam_credential").startsWith("4096:"), "the default is 4096");
		JdbcDomainRegistry strong = JdbcDomainRegistry.open(dataSource, true, 8192);
		Domain d = strong.findDomain("example.com").get();
		DomainChanges changes = new DomainChanges().createUser("bob").setPassword("bob", "bobpw".toCharArray());
		try {
			d.apply(changes);
		} finally {
			changes.clear();
		}
		assertTrue(text("SELECT c.credential_value FROM iam_credential c JOIN iam_entity e ON e.id = c.user_id WHERE e.name_key = 'bob'")
				.startsWith("8192:"));
		assertEquals(Outcome.AUTHENTICATED, d.authenticate(new PasswordCredential("bob", "bobpw".toCharArray(), REQUESTER)).getOutcome());
		assertEquals(Outcome.AUTHENTICATED, d.authenticate(new PasswordCredential("alice", "first".toCharArray(), REQUESTER)).getOutcome(),
				"a value made with the old count still works");
	}

	@Test
	void tooFewIterationsAreRefused() throws Exception {
		assertThrows(IllegalArgumentException.class, () -> new JdbcDomainRegistry(dataSource, 4095));
		assertThrows(IllegalArgumentException.class, () -> JdbcDomainRegistry.open(dataSource, true, 1000));
		assertEquals(4096, JdbcDomainRegistry.MIN_SCRAM_ITERATIONS);
		assertEquals(4096, JdbcDomainRegistry.DEFAULT_SCRAM_ITERATIONS);
	}

	@Test
	void theChangeSetsPasswordIsWipedByClearAndNotKeptByTheRegistry() throws Exception {
		DomainChanges changes = new DomainChanges().setPassword("alice", "wipe-me".toCharArray());
		char[] held = changes.getSteps().get(0).getPassword();
		domain.apply(changes);
		assertEquals("wipe-me", new String(held), "apply leaves the wiping to the caller");
		changes.clear();
		assertEquals(0, new String(held).replace("\0", "").length());
		assertEquals(Outcome.AUTHENTICATED, login("alice", "wipe-me").getOutcome());
	}

	@Test
	void anUnreachableDatabaseIsUnavailableAndStoresNothing() throws Exception {
		broken.set(Boolean.TRUE);
		assertThrows(UserRegistryUnavailableException.class, () -> domain.apply(new DomainChanges().createUser("zed")));
		broken.set(Boolean.FALSE);
		assertFalse(domain.findUser("zed").isPresent());
	}

	@Test
	void aNullChangeSetIsRefusedAndAnEmptyOneDoesNothing() throws Exception {
		assertThrows(IllegalArgumentException.class, () -> domain.apply(null));
		int before = count("SELECT COUNT(*) FROM iam_entity");
		domain.apply(new DomainChanges());
		assertEquals(before, count("SELECT COUNT(*) FROM iam_entity"));
	}

	@Test
	void theDomainReadsBackWhatWasWritten() throws Exception {
		apply(new DomainChanges().createUser("bob").createUser("carol").addMember("staff", "bob").addMember("staff", "carol"));
		List<User> users = domain.getUsers();
		assertEquals(Arrays.asList("Alice", "bob", "carol"), names(users));
		Group staff = domain.findGroup("STAFF").get();
		assertEquals(3, staff.getMembers().size());
	}

	private static List<String> names(List<User> users) {
		java.util.ArrayList<String> ret = new java.util.ArrayList<>();
		for (User u : users) {
			ret.add(u.getName());
		}
		return ret;
	}
}
