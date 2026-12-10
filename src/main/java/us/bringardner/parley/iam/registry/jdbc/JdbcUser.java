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

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;

import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.iam.domain.Group;
import us.bringardner.parley.iam.domain.Status;
import us.bringardner.parley.iam.domain.User;

/** A user read from the database. */
final class JdbcUser extends JdbcEntity implements User {

	JdbcUser(Db db, JdbcDomain domain, String id, String name, Status status) {
		super(db, domain, id, name, status);
	}

	@Override
	public Set<Group> getGroups() throws UserRegistryUnavailableException {
		return db.read(con -> {
			Set<Group> ret = new LinkedHashSet<>();
			try (PreparedStatement ps = con.prepareStatement(
					"SELECT g.id, g.kind, g.name, g.status_id FROM iam_membership m JOIN iam_active_entity g ON g.id = m.group_id"
							+ " WHERE m.domain_id = ? AND m.user_id = ? ORDER BY g.name_key")) {
				ps.setString(1, domain.getId());
				ps.setString(2, getId());
				try (ResultSet rs = ps.executeQuery()) {
					while (rs.next()) {
						ret.add((Group) from(db, domain, con, rs));
					}
				}
			}
			return Collections.unmodifiableSet(ret);
		});
	}

	@Override
	public Optional<Group> getPrimaryGroup() throws UserRegistryUnavailableException {
		String groupId = getAttributes().get(PRIMARY_GROUP_ATTRIBUTE);
		if (groupId == null) {
			return Optional.empty();
		}
		for (Group g : getGroups()) {
			if (g.getId().equals(groupId)) {
				return Optional.of(g);
			}
		}
		return Optional.empty();
	}
}
