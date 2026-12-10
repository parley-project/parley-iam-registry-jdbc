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
import java.util.Set;

import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.iam.domain.Group;
import us.bringardner.parley.iam.domain.Status;
import us.bringardner.parley.iam.domain.User;

/** A group read from the database. */
final class JdbcGroup extends JdbcEntity implements Group {

	JdbcGroup(Db db, JdbcDomain domain, String id, String name, Status status) {
		super(db, domain, id, name, status);
	}

	@Override
	public Set<User> getMembers() throws UserRegistryUnavailableException {
		return db.read(con -> {
			Set<User> ret = new LinkedHashSet<>();
			try (PreparedStatement ps = con.prepareStatement(
					"SELECT u.id, u.kind, u.name, u.status_id FROM iam_membership m JOIN iam_active_entity u ON u.id = m.user_id"
							+ " WHERE m.domain_id = ? AND m.group_id = ? ORDER BY u.name_key")) {
				ps.setString(1, domain.getId());
				ps.setString(2, getId());
				try (ResultSet rs = ps.executeQuery()) {
					while (rs.next()) {
						ret.add((User) from(db, domain, con, rs));
					}
				}
			}
			return Collections.unmodifiableSet(ret);
		});
	}
}
