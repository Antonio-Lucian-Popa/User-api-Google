package com.asusoftware.User_api.user.repository;

import com.asusoftware.User_api.user.model.Role;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface RoleRepository extends JpaRepository<Role, String> {

    // Returnează doar codurile rolurilor pentru un user (folosit la JWT)
    @Query("select r.code from User u join u.roles r where u.id = :userId")
    List<String> findCodesByUserId(java.util.UUID userId);
}
