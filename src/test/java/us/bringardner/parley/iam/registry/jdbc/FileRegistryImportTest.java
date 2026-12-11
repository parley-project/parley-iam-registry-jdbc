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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import us.bringardner.parley.iam.AuthenticationResult;
import us.bringardner.parley.iam.ParleyPermission;
import us.bringardner.parley.iam.ParleyPrincipal;
import us.bringardner.parley.iam.Requester;
import us.bringardner.parley.iam.UserRegistry;
import us.bringardner.parley.net.server.FileUserRegistry;
import us.bringardner.parley.iam.credential.PasswordCredential;

/** Moving a FileUserRegistry file into the database */
class FileRegistryImportTest {

	private TestDb database;
	private JdbcUserRegistry users;

	@BeforeEach
	void open() throws SQLException {
		database = new TestDb();
	}

	@AfterEach
	void close() throws Exception {
		try {
			if (users != null) {
				users.close();
			}
		} finally {
			database.close();
		}
	}

	/** The registry of a user file, read as the file registry reads it (nothing is written to a file) */
	private static UserRegistry source(String... lines) {
		return new FileUserRegistry() {
			{
				load(Arrays.asList(lines));
			}
		};
	}

	private FileRegistryImport.Report load(String domain, String... lines) throws Exception {
		FileRegistryImport.Report report = new FileRegistryImport(source(lines), domain).load(database.pool());
		users = new JdbcUserRegistry(database.pool(), domain, null, false);
		return report;
	}

	private ParleyPrincipal login(String user, String password) {
		AuthenticationResult result = users.authenticate(new PasswordCredential(user, password.toCharArray(), Requester.withoutAddress("test")));
		return result.getStatus() == AuthenticationResult.Status.AUTHENTICATED ? result.getPrincipal() : null;
	}

	private static Set<String> names(java.util.Collection<ParleyPrincipal> principals) {
		Set<String> ret = new TreeSet<>();
		for (ParleyPrincipal p : principals) {
			ret.add(p.getName());
		}
		return ret;
	}

	@Test
	void everythingInTheFileIsInTheDatabase() throws Exception {
		FileRegistryImport.Report report = load(null,
				"# the users",
				"",
				"domain: example.com , dkim.selector=mail",
				"group: staff@example.com , description=Staff",
				"alice@example.com , secret1 , admin|read , uid=1000|groups=staff@example.com;empty@example.com",
				"bob@example.com , , , enabled=false|groups=staff@example.com",
				"carol@other.org , , write , ");

		assertEquals(2, report.getDomains());
		assertEquals(2, report.getGroups());
		assertEquals(3, report.getUsers());
		assertEquals(1, report.getPasswords());
		assertEquals(0, report.getCarriedPasswords());

		assertEquals("mail", users.findDomain("example.com").getAttribute("dkim.selector"));
		assertNotNull(users.findDomain("other.org"));
		assertEquals("Staff", users.findPrincipal("staff@example.com").getAttribute("description"));
		assertNotNull(users.findPrincipal("empty@example.com"), "a group only a user names is still made");

		ParleyPrincipal alice = login("alice@example.com", "secret1");
		assertNotNull(alice);
		assertNull(login("alice@example.com", "wrong"));
		assertEquals("1000", alice.getAttribute("uid"));
		assertEquals(new TreeSet<>(Arrays.asList("empty@example.com", "staff@example.com")), names(users.findDirectGroups(alice)));
		Set<String> permissions = new TreeSet<>();
		for (ParleyPermission p : users.findGrants(alice)) {
			permissions.add(p.getName());
		}
		assertEquals(new TreeSet<>(Arrays.asList("admin", "read")), permissions);

		assertNull(users.findPrincipal("bob@example.com"), "enabled=false carries over: a switched-off user isn't found");
		assertTrue(names(users.findPrincipals("bob", UserRegistry.Kind.USER, 0)).contains("bob@example.com"), "but management still sees it");
		assertTrue(users.findGrants(users.findPrincipal("carol@other.org")).size() == 1);
	}

	@Test
	void aSavedScramValueKeepsThePassword() throws Exception {
		String value = ScramPassword.create("kept".toCharArray()).format();
		FileRegistryImport.Report report = load("example.com",
				"dave , {PBKDF2}210000:c2FsdA==:aGFzaA==;{SCRAM-SHA-256}" + value + ";{SCRAM-SHA-1}4096:YQ==:Yg==:Yw== , read , ",
				"erin , {PBKDF2}210000:c2FsdA==:aGFzaA== , read , ");

		assertEquals(1, report.getCarriedPasswords());
		assertEquals(0, report.getPasswords());
		assertNotNull(login("dave", "kept"));
		assertNull(login("dave", "other"));
		assertNull(login("erin", "anything"), "a hash alone can't become a password");
		assertEquals(1, report.getNotes().size());
		assertTrue(report.getNotes().get(0).startsWith("erin@example.com has no password"));
		assertEquals(1, database.count("SELECT COUNT(*) FROM iam_credential WHERE credential_type = 'scram-sha-256' AND user_id IN "
				+ "(SELECT id FROM iam_entity WHERE name = 'dave')"));
	}

	@Test
	void aNameWithNoDomainUsesTheDefaultDomain() throws Exception {
		load("example.com", "frank , pw , read , groups=staff", "group: team");

		ParleyPrincipal frank = login("frank@example.com", "pw");
		assertNotNull(frank);
		assertEquals(new TreeSet<>(Arrays.asList("staff@example.com")), names(users.findDirectGroups(frank)));
		assertNotNull(users.findPrincipal("team@example.com"));
		assertEquals(1, database.count("SELECT COUNT(*) FROM iam_entity WHERE kind = 'domain'"), "the default domain is made once");
	}

	@Test
	void aSourceThatCantBeUsedChangesNothingAndSaysEverythingWrong() throws Exception {
		UserRegistry source = source(
				"alice , pw , read , ");

		IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> new FileRegistryImport(source, null).load(database.pool()));
		assertTrue(e.getMessage().contains("nothing was changed"));
		assertTrue(e.getMessage().contains("alice has no @domain and no default domain was given"), e.getMessage());
		assertThrows(SQLException.class, () -> database.count("SELECT COUNT(*) FROM iam_entity"), "the database was not even opened");
	}

	@Test
	void aMembershipAcrossDomainsIsLeftOutAndSaid() throws Exception {
		FileRegistryImport.Report report = load(null,
				"bob@example.com , pw , , groups=staff@example.com;support@other.org",
				"carol@other.org , pw , , groups=support@other.org");

		assertEquals(2, report.getGroups(), "the group of the other domain is still made");
		assertEquals(1, report.getNotes().size());
		assertEquals("bob@example.com was not added to support@other.org: a group holds members of its own domain only", report.getNotes().get(0));
		ParleyPrincipal bob = login("bob@example.com", "pw");
		assertEquals(new TreeSet<>(Arrays.asList("staff@example.com")), names(users.findDirectGroups(bob)));
		assertEquals(new TreeSet<>(Arrays.asList("support@other.org")), names(users.findDirectGroups(login("carol@other.org", "pw"))));
	}

	@Test
	void aPermissionForOneResourceCantBeKept() throws Exception {
		UserRegistry source = new FileUserRegistry() {
			{
				load(Arrays.asList("alice@example.com , pw , read , "));
			}

			@Override
			public java.util.Set<ParleyPermission> findGrants(ParleyPrincipal principal) {
				return java.util.Collections.singleton(new us.bringardner.parley.iam.permission.BasicParleyPermission("read", us.bringardner.parley.iam.EntityId.random()));
			}
		};

		IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> new FileRegistryImport(source, null).check());
		assertTrue(e.getMessage().contains("alice@example.com holds read for one resource"), e.getMessage());
	}

	@Test
	void aSecondRunStopsAndLeavesWhatIsThere() throws Exception {
		load(null, "alice@example.com , pw , read , ");
		int before = database.count("SELECT COUNT(*) FROM iam_entity");

		UserRegistry again = source("zed@example.com , pw , read , ", "alice@example.com , pw , read , ");
		IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> new FileRegistryImport(again, null).load(database.pool()));
		assertTrue(e.getMessage().contains("example.com"), e.getMessage());
		assertEquals(before, database.count("SELECT COUNT(*) FROM iam_entity"), "nothing of the second run was kept");
		assertNotNull(login("alice@example.com", "pw"));
	}

	@Test
	void checkReadsTheSourceWithoutADatabase() throws Exception {
		FileRegistryImport.Report report = new FileRegistryImport(
				source("a@x.com , pw , , ", "b@x.com , {PBKDF2}1:a:b , , groups=g@x.com"), null).check();

		assertEquals(1, report.getDomains());
		assertEquals(1, report.getGroups());
		assertEquals(2, report.getUsers());
		assertEquals(1, report.getPasswords());
		assertEquals(1, report.getNotes().size());
	}
}
