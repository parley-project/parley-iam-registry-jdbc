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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import us.bringardner.parley.iam.AuthenticationResult;
import us.bringardner.parley.iam.AuthorizationResult;
import us.bringardner.parley.iam.EntityId;
import us.bringardner.parley.iam.ParleyPermission;
import us.bringardner.parley.iam.ParleyPrincipal;
import us.bringardner.parley.iam.PrincipalChanges;
import us.bringardner.parley.iam.Requester;
import us.bringardner.parley.iam.ScramCredentials;
import us.bringardner.parley.iam.StoredCredential;
import us.bringardner.parley.iam.StoredCredentialType;
import us.bringardner.parley.iam.UserRegistry;
import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.iam.credential.PasswordCredential;
import us.bringardner.parley.iam.credential.ProofCredential;
import us.bringardner.parley.iam.permission.BasicParleyPermission;

/** The registry as an application sees it: one {@link UserRegistry} over a database that holds every domain. */
class JdbcUserRegistryTest {

	private static final UserRegistry.Kind USER = UserRegistry.Kind.USER;
	private static final UserRegistry.Kind GROUP = UserRegistry.Kind.GROUP;
	private static final UserRegistry.Kind DOMAIN = UserRegistry.Kind.DOMAIN;

	private TestDb database;
	private JdbcUserRegistry users;

	@BeforeEach
	void open() throws SQLException, UserRegistryUnavailableException {
		database = new TestDb();
		users = new JdbcUserRegistry(database.dataSource(), "example.com", null, true);
	}

	@AfterEach
	void close() throws Exception {
		try {
			users.close();
		} finally {
			database.close();
		}
	}

	private void apply(PrincipalChanges changes) throws UserRegistryUnavailableException {
		assertTrue(users.apply(UserRegistry.SUPER_USER, changes), "the application may make every change");
	}

	/** example.com with Alice (a password) and Bob and the group staff, and other.org with its own Alice */
	private void fill() throws UserRegistryUnavailableException {
		apply(new PrincipalChanges().createDomain("example.com").createDomain("other.org")
				.createUser("Alice@example.com").setPassword("Alice@example.com", "secret1".toCharArray())
				.createUser("bob@example.com").createGroup("staff@example.com").createUser("alice@other.org"));
	}

	private static Set<String> names(Set<ParleyPrincipal> principals) {
		Set<String> ret = new TreeSet<>();
		for (ParleyPrincipal p : principals) {
			ret.add(p.getName());
		}
		return ret;
	}

	private static Set<String> names(List<ParleyPrincipal> principals) {
		Set<String> ret = new TreeSet<>();
		for (ParleyPrincipal p : principals) {
			ret.add(p.getName());
		}
		return ret;
	}

	private ParleyPrincipal login(String user, String password) {
		AuthenticationResult result = users.authenticate(new PasswordCredential(user, password.toCharArray(), Requester.withoutAddress("test")));
		return result.getStatus() == AuthenticationResult.Status.AUTHENTICATED ? result.getPrincipal() : null;
	}

	// ---------- names, domains and kinds ----------

	@Test
	void aNameIsNameAtDomainAndAnyCaseFindsIt() throws Exception {
		fill();
		ParleyPrincipal alice = users.findPrincipal("ALICE@Example.COM");
		assertNotNull(alice);
		assertEquals("Alice@example.com", alice.getName(), "the name as it was created, in its domain");
		assertEquals(USER, alice.getKind());
		assertEquals(alice, users.findPrincipal(alice.getId()));
		assertNotEquals(alice, users.findPrincipal("alice@other.org"), "the same name in another domain is another user");
		assertNull(users.findPrincipal("nobody@example.com"));
		assertNull(users.findPrincipal("alice@nowhere.net"));
		assertNull(users.findPrincipal(EntityId.random()));
		assertNull(users.findPrincipal(UserRegistry.SUPER_USER.getName()), "the application is never looked up");
	}

	@Test
	void aBareNameIsAMemberOfTheDefaultDomainAndOtherwiseADomain() throws Exception {
		fill();
		assertEquals("Alice@example.com", users.findPrincipal("alice").getName());
		ParleyPrincipal domain = users.findPrincipal("example.com");
		assertEquals(DOMAIN, domain.getKind());
		assertEquals("example.com", domain.getName());
		assertEquals(DOMAIN, users.findPrincipal("other.org").getKind());
	}

	@Test
	void findUserAndFindDomainNeverTakeOneForTheOther() throws Exception {
		fill();
		assertNotNull(users.findUser("alice@example.com"));
		assertNotNull(users.findUser("alice"));
		assertNull(users.findUser("staff@example.com"), "a group is not a user");
		assertNull(users.findUser("example.com"), "a domain is not a user");
		assertNotNull(users.findDomain("example.com"));
		assertNull(users.findDomain("alice@example.com"));
		assertNull(users.findDomain("alice"));
		assertEquals(GROUP, users.findPrincipal("staff@example.com").getKind());
	}

	@Test
	void everyActiveDomainIsListed() throws Exception {
		assertTrue(users.findDomains().isEmpty());
		fill();
		assertEquals(new TreeSet<>(Arrays.asList("example.com", "other.org")), names(users.findDomains()));
	}

	@Test
	void aRegistryWithNoDefaultDomainNeedsTheDomainInAName() throws Exception {
		try (TestDb other = new TestDb()) {
			JdbcUserRegistry none = new JdbcUserRegistry(other.dataSource(), null, null, true);
			try {
				assertTrue(none.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createDomain("example.com")));
				IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
						() -> none.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createUser("alice")));
				assertTrue(e.getMessage().contains("domain"), e.getMessage());
				assertTrue(none.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createUser("alice@example.com")));
				assertNull(none.findPrincipal("alice"), "a bare name has nowhere to go");
				assertNotNull(none.findPrincipal("alice@example.com"));
			} finally {
				none.close();
			}
		}
	}

	@Test
	void aBareNameCreatesAMemberOfTheDefaultDomain() throws Exception {
		apply(new PrincipalChanges().createDomain("example.com").createUser("carol").createGroup("team"));
		assertEquals("carol@example.com", users.findUser("carol").getName());
		assertEquals("team@example.com", users.findPrincipal("team@example.com").getName());
	}

	@Test
	void namesThatCantBeUsedAreRefused() throws Exception {
		fill();
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createUser("alice@example.com")), "taken");
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createGroup("ALICE@example.com")), "taken by a user");
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createDomain("EXAMPLE.com")), "domain taken");
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createUser("x@nowhere.net")), "no such domain");
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createDomain("a@b")), "no @ in a domain");
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createUser(UserRegistry.SUPER_USER.getName())), "reserved");
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createUser("@example.com")), "no name");
		String tooLong = new String(new char[256]).replace('\0', 'a');
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createUser(tooLong + "@example.com")), "too long");
	}

	// ---------- logging in ----------

	@Test
	void aPasswordIsOneScramValueAndLogsTheUserIn() throws Exception {
		fill();
		ParleyPrincipal alice = login("alice@example.com", "secret1");
		assertNotNull(alice);
		assertEquals("Alice@example.com", alice.getName());
		assertNotNull(login("alice", "secret1"), "a bare name is the default domain's");
		assertNull(login("alice@example.com", "wrong"));
		assertNull(login("alice@other.org", "secret1"), "the other Alice has no password");
		assertNull(login("nobody@example.com", "secret1"));
		assertNull(login("example.com", "secret1"), "a domain can't log in");

		StoredCredential stored = users.findStoredCredential("alice@example.com", StoredCredentialType.SCRAM_SHA_256);
		assertNotNull(stored);
		assertTrue(stored.getValue() instanceof ScramCredentials);
		assertNull(users.findStoredCredential("bob@example.com", StoredCredentialType.SCRAM_SHA_256));
		assertEquals(1, database.count("SELECT COUNT(*) FROM iam_credential WHERE credential_type = 'scram-sha-256'"));

		apply(new PrincipalChanges().setPassword("alice@example.com", "changed".toCharArray()));
		assertNull(login("alice@example.com", "secret1"));
		assertNotNull(login("alice@example.com", "changed"));
		assertEquals(1, database.count("SELECT COUNT(*) FROM iam_credential WHERE credential_type = 'scram-sha-256'"), "still one value");
		apply(new PrincipalChanges().removePassword("alice@example.com"));
		assertNull(login("alice@example.com", "changed"));
	}

	@Test
	void aProofIsLeftToTheFrameworkWhichReadsTheStoredValue() throws Exception {
		fill();
		AuthenticationResult result = users.authenticate(new ProofCredential("alice@example.com", StoredCredentialType.SCRAM_SHA_256,
				stored -> true, Requester.withoutAddress("test")));
		assertEquals(AuthenticationResult.Status.UNSUPPORTED, result.getStatus());
	}

	@Test
	void anImportedPasswordValueKeepsThePasswordItCameFrom() throws Exception {
		fill();
		ScramCredentials value = ScramPassword.create("imported".toCharArray());
		assertTrue(users.importPassword(UserRegistry.SUPER_USER, "bob@example.com", value));
		assertNotNull(login("bob@example.com", "imported"));
		assertEquals(value.format(), ((ScramCredentials) users.findStoredCredential("bob@example.com", StoredCredentialType.SCRAM_SHA_256).getValue()).format());

		assertThrows(IllegalArgumentException.class, () -> users.importPassword(UserRegistry.SUPER_USER, "staff@example.com", value), "a group has no password");
		assertThrows(IllegalArgumentException.class, () -> users.importPassword(UserRegistry.SUPER_USER, "nobody@example.com", value));
		ParleyPrincipal bob = users.findPrincipal("bob@example.com");
		assertFalse(users.importPassword(bob, "bob@example.com", value), "only an administrator imports");
		assertFalse(users.importPassword(null, "bob@example.com", value));
	}

	@Test
	void whatLoginMethodsAreOfferedIsWhatEveryDomainAllows() throws Exception {
		assertTrue(users.supports(ProofCredential.class, StoredCredentialType.SCRAM_SHA_256), "no domain yet: the registry's setting");
		assertFalse(users.supports(PasswordCredential.class, null), "plain is not in the default mechanisms");
		fill();
		assertEquals(Collections.singletonList("scram-sha-256"), users.getMechanisms());
		assertEquals(2, database.count("SELECT COUNT(*) FROM iam_domain_auth_mechanism WHERE mechanism = 'scram-sha-256'"));
		assertTrue(users.supports(ProofCredential.class, StoredCredentialType.SCRAM_SHA_256));
		assertFalse(users.supports(ProofCredential.class, StoredCredentialType.SSH_PUBLIC_KEYS));
		assertFalse(users.supports(PasswordCredential.class, null));
		assertFalse(users.supports(ProofCredential.class, null));

		database.update("INSERT INTO iam_domain_auth_mechanism (domain_id, mechanism) SELECT id, 'plain' FROM iam_entity WHERE name = 'example.com'");
		assertFalse(users.supports(PasswordCredential.class, null), "other.org does not allow it");
		database.update("INSERT INTO iam_domain_auth_mechanism (domain_id, mechanism) SELECT id, 'plain' FROM iam_entity WHERE name = 'other.org'");
		assertTrue(users.supports(PasswordCredential.class, null), "now every domain does");
	}

	@Test
	void aNewDomainGetsTheMechanismsOfTheSetting() throws Exception {
		try (TestDb other = new TestDb()) {
			JdbcUserRegistry plain = new JdbcUserRegistry(other.dataSource(), null, Arrays.asList("SCRAM-SHA-256", "plain", "scram-sha-256"), true);
			try {
				assertEquals(Arrays.asList("scram-sha-256", "plain"), plain.getMechanisms(), "lower case, once each");
				assertTrue(plain.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createDomain("example.com")));
				assertEquals(2, other.count("SELECT COUNT(*) FROM iam_domain_auth_mechanism"));
				assertTrue(plain.supports(PasswordCredential.class, null));
			} finally {
				plain.close();
			}
		}
	}

	// ---------- attributes ----------

	@Test
	void attributesBelongToUsersGroupsAndDomains() throws Exception {
		fill();
		apply(new PrincipalChanges().setAttribute("alice@example.com", "uid", "1000").setAttribute("staff@example.com", "gid", "100")
				.setAttribute("example.com", "dkim.selector", "mail").setAttribute("bob@example.com", "alias.sales@example.com", "true"));
		assertEquals("1000", users.findPrincipal("alice@example.com").getAttribute("uid"));
		assertEquals("mail", users.findDomain("example.com").getAttribute("dkim.selector"));
		assertEquals(new TreeSet<>(Arrays.asList("Alice@example.com")), names(users.findByAttribute("uid", 1000)));
		assertEquals(new TreeSet<>(Arrays.asList("staff@example.com")), names(users.findByAttribute("gid", "100")));
		assertEquals(new TreeSet<>(Arrays.asList("bob@example.com")), names(users.findByAttribute("alias.sales@example.com", "true")));
		assertTrue(users.findByAttribute("uid", 7).isEmpty());

		apply(new PrincipalChanges().setAttribute("alice@example.com", "uid", "1001"));
		assertEquals("1001", users.findPrincipal("alice@example.com").getAttribute("uid"), "replaced, not added");
		apply(new PrincipalChanges().setAttribute("alice@example.com", "uid", null));
		assertNull(users.findPrincipal("alice@example.com").getAttribute("uid"), "no value removes it");
	}

	@Test
	void anAttributeTakesALongNameAndALongValueAndNoMore() throws Exception {
		fill();
		String name = new String(new char[320]).replace('\0', 'n');
		String value = new String(new char[4000]).replace('\0', 'v');
		apply(new PrincipalChanges().setAttribute("alice@example.com", name, value));
		assertEquals(value, users.findPrincipal("alice@example.com").getAttribute(name));
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().setAttribute("alice@example.com", name + "n", "x")));
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().setAttribute("alice@example.com", "other", value + "v")));
	}

	@Test
	void aPrimaryGroupIsOneOfTheUsersGroups() throws Exception {
		fill();
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER,
				new PrincipalChanges().setAttribute("bob@example.com", "primary_group", "staff")), "not in it yet");
		apply(new PrincipalChanges().addMember("staff@example.com", "bob@example.com").setAttribute("bob@example.com", "primary_group", "staff"));
		ParleyPrincipal staff = users.findPrincipal("staff@example.com");
		assertEquals(staff.getId().getValue(), users.findPrincipal("bob@example.com").getAttribute("primary_group"));
		apply(new PrincipalChanges().removeMember("staff@example.com", "bob@example.com"));
		assertNull(users.findPrincipal("bob@example.com").getAttribute("primary_group"), "leaving the group ends it");
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER,
				new PrincipalChanges().setAttribute("staff@example.com", "primary_group", "staff")), "only a user has one");
	}

	// ---------- groups ----------

	@Test
	void groupsNestAndMembershipIsFollowed() throws Exception {
		fill();
		apply(new PrincipalChanges().createGroup("everyone@example.com").addMember("staff@example.com", "alice@example.com")
				.addMember("everyone@example.com", "staff@example.com").addMember("everyone@example.com", "bob"));
		ParleyPrincipal alice = users.findPrincipal("alice@example.com");
		assertEquals(new TreeSet<>(Arrays.asList("everyone@example.com", "staff@example.com")), names(users.findGroups(alice)));
		assertEquals(new TreeSet<>(Arrays.asList("staff@example.com")), names(users.findDirectGroups(alice)));
		ParleyPrincipal everyone = users.findPrincipal("everyone@example.com");
		assertEquals(new TreeSet<>(Arrays.asList("bob@example.com", "staff@example.com")), names(users.findMembers(everyone)), "direct members only");
		assertEquals(new TreeSet<>(Arrays.asList("everyone@example.com")), names(users.findGroups(users.findPrincipal("staff@example.com"))));
		assertTrue(users.findGroups(users.findPrincipal("example.com")).isEmpty());
		assertTrue(users.findMembers(alice).isEmpty());

		apply(new PrincipalChanges().addMember("staff@example.com", "alice@example.com")); // again: nothing changes
		assertEquals(1, database.count("SELECT COUNT(*) FROM iam_membership WHERE group_id IN (SELECT id FROM iam_entity WHERE name = 'staff')"));
	}

	@Test
	void aGroupCantBeInItselfOrInsideAGroupItHolds() throws Exception {
		fill();
		apply(new PrincipalChanges().createGroup("everyone@example.com").addMember("everyone@example.com", "staff@example.com"));
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().addMember("staff@example.com", "everyone@example.com")));
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().addMember("staff@example.com", "staff@example.com")));
	}

	@Test
	void aMemberMustBeAUserOrGroupOfTheSameDomain() throws Exception {
		fill();
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().addMember("staff@example.com", "alice@other.org")));
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().addMember("staff@example.com", "other.org")), "a domain is not a member");
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().addMember("bob@example.com", "alice@example.com")), "a user is not a group");
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().addMember("staff@example.com", "nobody@example.com")));
	}

	// ---------- changing: who may, and all or nothing ----------

	@Test
	void aChangeSetIsAllOrNothing() throws Exception {
		fill();
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER,
				new PrincipalChanges().createUser("dave@example.com").setAttribute("dave@example.com", "uid", "5").createUser("x@nowhere.net")));
		assertNull(users.findPrincipal("dave@example.com"), "the first steps were undone");
		assertEquals(0, database.count("SELECT COUNT(*) FROM iam_entity WHERE name = 'dave'"));
	}

	@Test
	void onlyAnAdministratorChangesTheRegistry() throws Exception {
		fill();
		ParleyPrincipal bob = users.findPrincipal("bob@example.com");
		assertFalse(users.canModify(null));
		assertTrue(users.canModify(UserRegistry.SUPER_USER));
		assertFalse(users.canModify(bob));
		assertFalse(users.apply(bob, new PrincipalChanges().createUser("eve@example.com")), "refused, not a fault");
		assertNull(users.findPrincipal("eve@example.com"));
		assertFalse(users.apply(null, new PrincipalChanges().createUser("eve@example.com")));

		apply(new PrincipalChanges().grant("staff@example.com", new BasicParleyPermission("admin", null)).addMember("staff@example.com", "bob@example.com"));
		assertTrue(users.canModify(bob), "through the group staff");
		assertFalse(users.canModify(users.findPrincipal("alice@example.com")));
		assertTrue(users.apply(bob, new PrincipalChanges().createUser("eve@example.com")));
		assertNotNull(users.findPrincipal("eve@example.com"));

		apply(new PrincipalChanges().setEnabled("bob@example.com", false));
		assertFalse(users.canModify(bob), "a user who is switched off holds nothing");
	}

	@Test
	void aUserChangesOnlyTheirOwnAttributesAndPassword() throws Exception {
		fill();
		ParleyPrincipal bob = users.findPrincipal("bob@example.com");
		assertTrue(users.apply(bob, new PrincipalChanges().setAttribute("bob@example.com", "forward", "me@elsewhere.net")
				.setPassword("bob@example.com", "mine".toCharArray())));
		assertEquals("me@elsewhere.net", users.findPrincipal("bob@example.com").getAttribute("forward"));
		assertNotNull(login("bob@example.com", "mine"));

		assertFalse(users.apply(bob, new PrincipalChanges().setAttribute("bob@example.com", "forward", "other@elsewhere.net")
				.setAttribute("alice@example.com", "forward", "x@y.net")), "one step is not theirs, so none is made");
		assertEquals("me@elsewhere.net", users.findPrincipal("bob@example.com").getAttribute("forward"));
		assertFalse(users.apply(bob, new PrincipalChanges().setAttribute("alice@example.com", "forward", "x@y.net")));
		assertFalse(users.apply(bob, new PrincipalChanges().setPassword("alice@example.com", "x".toCharArray())));
		assertFalse(users.apply(bob, new PrincipalChanges().setEnabled("bob@example.com", false)), "their own state is not their own data");
		assertFalse(users.apply(bob, new PrincipalChanges().addMember("staff@example.com", "bob@example.com")));
		assertFalse(users.apply(bob, new PrincipalChanges().grant("bob@example.com", new BasicParleyPermission("admin", null))));
		assertTrue(users.isEnabled(bob));
		assertFalse(users.canModify(bob), "owning one's data is not administering");

		ParleyPrincipal pretender = new us.bringardner.parley.iam.principal.BasicParleyPrincipal(EntityId.random(), "bob@example.com", false, null);
		assertFalse(users.apply(pretender, new PrincipalChanges().setAttribute("bob@example.com", "forward", "evil@y.net")), "an id the registry doesn't hold");

		apply(new PrincipalChanges().setEnabled("bob@example.com", false));
		assertFalse(users.apply(bob, new PrincipalChanges().setAttribute("bob@example.com", "forward", "late@y.net")), "a user who is off owns nothing");
	}

	// ---------- permissions ----------

	@Test
	void permissionsComeFromTheUsersOwnGrantsAndItsGroups() throws Exception {
		fill();
		apply(new PrincipalChanges().createGroup("everyone@example.com").addMember("staff@example.com", "bob@example.com")
				.addMember("everyone@example.com", "staff@example.com").grant("everyone@example.com", new BasicParleyPermission("read", null))
				.grant("alice@example.com", new BasicParleyPermission("write", null)));
		ParleyPrincipal bob = users.findPrincipal("bob@example.com");
		ParleyPrincipal alice = users.findPrincipal("alice@example.com");
		assertTrue(asks(bob, "read").isAllowed(), "through staff and everyone");
		assertFalse(asks(bob, "write").isAllowed());
		assertTrue(asks(alice, "write").isAllowed());
		assertFalse(asks(alice, "read").isAllowed());
		assertTrue(users.checkPermission(Requester.withoutAddress("test").loggedIn(AuthenticationResult.authenticated(bob, "test")),
				new BasicParleyPermission("read", EntityId.random()), null).isAllowed(), "a grant is for the whole server, so it covers a resource");
		assertFalse(users.checkPermission(Requester.withoutAddress("test"), new BasicParleyPermission("read", null), null).isAllowed(), "nobody logged in");

		assertEquals(new TreeSet<>(Arrays.asList("write")), permissionNames(users.findGrants(alice)));
		assertEquals(new TreeSet<>(Arrays.asList("read")), permissionNames(users.findGrants(users.findPrincipal("everyone@example.com"))));
		assertTrue(users.findGrants(bob).isEmpty(), "what its groups hold is not its own");

		apply(new PrincipalChanges().revoke("alice@example.com", new BasicParleyPermission("WRITE", null)));
		assertFalse(asks(alice, "write").isAllowed());
		apply(new PrincipalChanges().grant("alice@example.com", new BasicParleyPermission("write", null)).grant("alice@example.com", new BasicParleyPermission("WRITE", null)));
		assertEquals(1, users.findGrants(alice).size(), "a permission is held once, whatever its case");
	}

	private AuthorizationResult asks(ParleyPrincipal who, String permission) {
		return users.checkPermission(Requester.withoutAddress("test").loggedIn(AuthenticationResult.authenticated(who, "test")),
				new BasicParleyPermission(permission, null), null);
	}

	private static Set<String> permissionNames(Set<ParleyPermission> permissions) {
		Set<String> ret = new TreeSet<>();
		for (ParleyPermission p : permissions) {
			ret.add(p.getName());
		}
		return ret;
	}

	@Test
	void onlyServerWideGrantsToUsersAndGroupsAreKept() throws Exception {
		fill();
		assertTrue(users.supportsGrant(false, false));
		assertTrue(users.supportsGrant(true, false));
		assertFalse(users.supportsGrant(false, true));
		assertFalse(users.supportsGrant(true, true));
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER,
				new PrincipalChanges().grant("alice@example.com", new BasicParleyPermission("read", EntityId.random()))));
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER,
				new PrincipalChanges().grant("example.com", new BasicParleyPermission("read", null))), "a domain holds none");
	}

	// ---------- managing: what is switched off, what is deleted ----------

	@Test
	void aSwitchedOffUserIsNotFoundForLoginsButIsListedForManaging() throws Exception {
		fill();
		ParleyPrincipal bob = users.findPrincipal("bob@example.com");
		apply(new PrincipalChanges().setEnabled("bob@example.com", false).addMember("staff@example.com", "bob@example.com"));
		assertNull(users.findPrincipal("bob@example.com"));
		assertNull(users.findUser("bob@example.com"));
		assertFalse(users.isEnabled(bob));
		assertTrue(names(users.findPrincipals("bob", USER, 0)).contains("bob@example.com"));
		assertEquals(new TreeSet<>(Arrays.asList("staff@example.com")), names(users.findDirectGroups(bob)), "its groups can be seen while it is off");
		assertTrue(users.findGroups(bob).isEmpty());
		assertFalse(names(users.findMembers(users.findPrincipal("staff@example.com"))).contains("bob@example.com"));
		apply(new PrincipalChanges().setEnabled("bob@example.com", true));
		assertNotNull(users.findPrincipal("bob@example.com"));
		assertTrue(users.isEnabled(bob));
		assertTrue(users.isEnabled(users.findPrincipal("staff@example.com")), "a group has no on and off");
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().setEnabled("staff@example.com", false)));
	}

	@Test
	void switchingADomainOffSwitchesItsUsersOff() throws Exception {
		fill();
		assertNotNull(login("alice@example.com", "secret1"));
		apply(new PrincipalChanges().setEnabled("example.com", false));
		assertNull(users.findPrincipal("alice@example.com"));
		assertNull(users.findDomain("example.com"));
		assertNull(login("alice@example.com", "secret1"));
		assertNotNull(users.findPrincipal("alice@other.org"), "another domain is not touched");
		assertEquals(new TreeSet<>(Arrays.asList("other.org")), names(users.findDomains()));
		assertTrue(names(users.findPrincipals("example", DOMAIN, 0)).contains("example.com"), "managing still sees it");
		apply(new PrincipalChanges().setEnabled("example.com", true));
		assertNotNull(login("alice@example.com", "secret1"));
	}

	@Test
	void aDeletedUserFreesItsNameAndTakesWhatHungOnIt() throws Exception {
		fill();
		apply(new PrincipalChanges().addMember("staff@example.com", "bob@example.com").grant("bob@example.com", new BasicParleyPermission("read", null)));
		ParleyPrincipal oldBob = users.findPrincipal("bob@example.com");
		apply(new PrincipalChanges().delete("bob@example.com").delete("nobody@example.com"));
		assertNull(users.findPrincipal("bob@example.com"));
		assertNull(users.findPrincipal(oldBob.getId()));
		assertTrue(names(users.findPrincipals("bob", UserRegistry.Kind.ANY, 0)).isEmpty());
		assertEquals(0, database.count("SELECT COUNT(*) FROM iam_membership WHERE user_id = '" + oldBob.getId() + "'"));
		assertEquals(0, database.count("SELECT COUNT(*) FROM iam_grant WHERE entity_id = '" + oldBob.getId() + "'"));
		assertEquals(1, database.count("SELECT COUNT(*) FROM iam_entity WHERE id = '" + oldBob.getId() + "'"), "the record is kept");
		assertThrows(IllegalArgumentException.class, () -> users.findDirectGroups(oldBob));

		apply(new PrincipalChanges().createUser("bob@example.com"));
		assertNotEquals(oldBob.getId(), users.findPrincipal("bob@example.com").getId(), "a new user, not the old one");
	}

	@Test
	void aDeletedGroupLeavesNoPrimaryGroupBehind() throws Exception {
		fill();
		apply(new PrincipalChanges().addMember("staff@example.com", "bob@example.com").setAttribute("bob@example.com", "primary_group", "staff"));
		apply(new PrincipalChanges().delete("staff@example.com"));
		assertNull(users.findPrincipal("bob@example.com").getAttribute("primary_group"));
		assertTrue(users.findGroups(users.findPrincipal("bob@example.com")).isEmpty());
	}

	@Test
	void aDeletedDomainTakesItsUsersAndGroupsAndFreesItsName() throws Exception {
		fill();
		ParleyPrincipal oldDomain = users.findDomain("other.org");
		apply(new PrincipalChanges().delete("other.org"));
		assertNull(users.findDomain("other.org"));
		assertNull(users.findPrincipal("alice@other.org"));
		assertNotNull(users.findPrincipal("alice@example.com"));
		apply(new PrincipalChanges().createDomain("other.org").createUser("alice@other.org"));
		assertNotEquals(oldDomain.getId(), users.findDomain("other.org").getId());
		assertNotNull(users.findPrincipal("alice@other.org"));
	}

	@Test
	void principalsAreListedByThePrefixOfTheirNames() throws Exception {
		fill();
		apply(new PrincipalChanges().createUser("alan@example.com").createUser("a_b@example.com"));
		assertEquals(new TreeSet<>(Arrays.asList("Alice@example.com", "alan@example.com", "alice@other.org")), names(users.findPrincipals("al", USER, 0)));
		assertEquals(new TreeSet<>(Arrays.asList("alice@other.org")), names(users.findPrincipals("alice@o", UserRegistry.Kind.ANY, 0)));
		assertEquals(new TreeSet<>(Arrays.asList("Alice@example.com", "alice@other.org")), names(users.findPrincipals("alice@", USER, 0)));
		assertEquals(new TreeSet<>(Arrays.asList("a_b@example.com")), names(users.findPrincipals("a_", USER, 0)), "_ is not a wildcard");
		assertEquals(new TreeSet<>(Arrays.asList("example.com")), names(users.findPrincipals("ex", UserRegistry.Kind.ANY, 0)));
		assertEquals(new TreeSet<>(Arrays.asList("staff@example.com")), names(users.findPrincipals("st", GROUP, 0)));
		assertEquals(2, users.findPrincipals("al", USER, 2).size());
		assertEquals(2, users.findPrincipals("", DOMAIN, 0).size());
		assertEquals(8, users.findPrincipals(null, UserRegistry.Kind.ANY, 0).size());
		List<String> sorted = new ArrayList<>();
		for (ParleyPrincipal p : users.findPrincipals("", UserRegistry.Kind.ANY, 0)) {
			sorted.add(p.getName().toLowerCase());
		}
		List<String> copy = new ArrayList<>(sorted);
		Collections.sort(copy);
		assertEquals(copy, sorted, "sorted by name");
	}

	@Test
	void whatIsNotInTheRegistryIsRefusedForManaging() throws Exception {
		fill();
		ParleyPrincipal stranger = new us.bringardner.parley.iam.principal.BasicParleyPrincipal(EntityId.random(), "x@example.com", false, null);
		assertThrows(IllegalArgumentException.class, () -> users.findGrants(stranger));
		assertThrows(IllegalArgumentException.class, () -> users.findDirectGroups(stranger));
		assertThrows(IllegalArgumentException.class, () -> users.findGrants(null));
		assertFalse(users.isEnabled(stranger));
		assertFalse(users.isEnabled(null));
	}

	@Test
	void anEmptyChangeSetMakesNothingAndNeedsTheAuthorityAnyway() throws Exception {
		fill();
		assertTrue(users.apply(UserRegistry.SUPER_USER, new PrincipalChanges()));
		assertFalse(users.apply(users.findPrincipal("bob@example.com"), new PrincipalChanges()));
		assertThrows(IllegalArgumentException.class, () -> users.apply(UserRegistry.SUPER_USER, null));
		assertFalse(users.refresh(), "a database is always current");
	}
}
