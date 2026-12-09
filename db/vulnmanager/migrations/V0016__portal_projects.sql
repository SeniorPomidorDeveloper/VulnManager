CREATE TABLE portal_user (
    id                  uuid        NOT NULL DEFAULT gen_random_uuid(),
    tenant_id           text        NOT NULL REFERENCES tenant (id),
    identity_issuer     text        NOT NULL CHECK (btrim(identity_issuer) <> ''),
    identity_subject    text        NOT NULL CHECK (btrim(identity_subject) <> ''),
    display_name        text        NOT NULL CHECK (btrim(display_name) <> ''),
    email               text        NOT NULL CHECK (btrim(email) <> ''),
    can_create_projects boolean     NOT NULL DEFAULT false,
    created_at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, identity_issuer, identity_subject)
);

CREATE UNIQUE INDEX portal_user_email_idx ON portal_user (tenant_id, lower(email));

CREATE TABLE portal_project (
    tenant_id   text        NOT NULL,
    product_id  text        NOT NULL,
    name        text        NOT NULL CHECK (btrim(name) <> ''),
    description text        NOT NULL DEFAULT '',
    owner_id    uuid        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, product_id),
    FOREIGN KEY (tenant_id, product_id) REFERENCES product (tenant_id, id),
    FOREIGN KEY (tenant_id, owner_id) REFERENCES portal_user (tenant_id, id)
);

CREATE INDEX portal_project_owner_idx ON portal_project (tenant_id, owner_id, product_id);

CREATE TABLE portal_project_member (
    tenant_id  text        NOT NULL,
    product_id text        NOT NULL,
    user_id    uuid        NOT NULL,
    added_at   timestamptz NOT NULL DEFAULT now(),
    added_by   uuid        NOT NULL,
    PRIMARY KEY (tenant_id, product_id, user_id),
    FOREIGN KEY (tenant_id, product_id) REFERENCES portal_project (tenant_id, product_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES portal_user (tenant_id, id),
    FOREIGN KEY (tenant_id, added_by) REFERENCES portal_user (tenant_id, id)
);

CREATE INDEX portal_project_member_user_idx ON portal_project_member (tenant_id, user_id, product_id);
