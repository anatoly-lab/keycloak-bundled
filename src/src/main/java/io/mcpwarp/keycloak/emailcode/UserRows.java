package io.mcpwarp.keycloak.emailcode;

import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.cache.UserCache;
import org.keycloak.models.jpa.entities.UserEntity;
import org.keycloak.storage.UserStorageUtil;

/**
 * Reads an account as it is in the database now, past Keycloak's user cache and the state this
 * transaction has already loaded. Keycloak has no API for this, and Hibernate writes all columns
 * of a changed user, so working on an old copy could undo what another transaction committed.
 */
final class UserRows {

    private UserRows() {
    }

    /**
     * Also keeps other transactions from changing the user row until this one ends. They can
     * still add credentials, identity provider links and consents, which are rows of their own.
     *
     * @return the account, or {@code null} when it no longer exists
     */
    static UserModel lockAndReload(KeycloakSession session, RealmModel realm, String userId) {
        return reload(session, realm, userId, LockModeType.PESSIMISTIC_WRITE);
    }

    /** @return the account, or {@code null} when it no longer exists */
    static UserModel reload(KeycloakSession session, RealmModel realm, String userId) {
        return reload(session, realm, userId, LockModeType.NONE);
    }

    private static UserModel reload(KeycloakSession session, RealmModel realm, String userId, LockModeType lock) {
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        UserEntity row = em.find(UserEntity.class, userId);
        if (row != null) {
            em.refresh(row, lock);
        }
        UserModel cached = session.users().getUserById(realm, userId);
        UserCache cache = UserStorageUtil.userCache(session);
        if (cached == null || cache == null) {
            return cached;
        }
        cache.evict(realm, cached);
        return session.users().getUserById(realm, userId);
    }
}
