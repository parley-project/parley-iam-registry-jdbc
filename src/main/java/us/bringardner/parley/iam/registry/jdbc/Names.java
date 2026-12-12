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

import us.bringardner.parley.iam.UserRegistry;

/**
 * A name as a caller gives it: {@code local@domain} for a user or a group, or one word for a domain (or for a user or
 * group of the registry's default domain). It is split at the last {@code @} (decision 117).
 */
final class Names {

	/** The longest name or domain name; the column is 255 characters */
	static final int MAX_LENGTH = 255;

	/** The part before the last {@code @}, or the whole name when it has none */
	final String local;
	/** The part after the last {@code @}, or null when the name has none */
	final String domain;

	private Names(String local, String domain) {
		this.local = local;
		this.domain = domain;
	}

	/** @return the parts, or null when the name is empty or has an empty part */
	static Names parse(String name) {
		if (name == null || name.isEmpty()) {
			return null;
		}
		int at = name.lastIndexOf('@');
		if (at < 0) {
			return new Names(name, null);
		}
		if (at == 0 || at == name.length() - 1) {
			return null;
		}
		return new Names(name.substring(0, at), name.substring(at + 1));
	}

	/** @return why this is not a name a user or group can be given, or null when it is one */
	static String problemWithMemberName(String local) {
		String p = problemWithAnyName(local);
		if (p != null) {
			return p;
		}
		if (local.indexOf('@') >= 0) {
			return "a user or group name can't contain @";
		}
		return null;
	}

	/** @return why this is not a name a domain can be given, or null when it is one */
	static String problemWithDomainName(String name) {
		String p = problemWithAnyName(name);
		if (p != null) {
			return p;
		}
		if (name.indexOf('@') >= 0) {
			return "a domain name can't contain @";
		}
		return null;
	}

	private static String problemWithAnyName(String name) {
		if (name == null || name.isEmpty()) {
			return "the name is empty";
		}
		if (name.length() > MAX_LENGTH) {
			return "the name is longer than " + MAX_LENGTH + " characters";
		}
		if (!name.equals(name.trim())) {
			return "the name starts or ends with a space";
		}
		if (name.equalsIgnoreCase(UserRegistry.SUPER_USER.getName())) {
			return "that name is reserved for the application";
		}
		return null;
	}
}
