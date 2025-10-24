;; cgravity-tokenry

;; Error code definitions
(define-constant ERR_ITEM_MISSING (err u401))
(define-constant ERR_DUPLICATE_ENTRY (err u402))
(define-constant ERR_LABEL_INVALID (err u403))
(define-constant ERR_METRICS_INVALID (err u404))
(define-constant ERR_FORBIDDEN_ACTION (err u405))
(define-constant ERR_SOURCE_INVALID (err u406))
(define-constant ERR_RESTRICTED_OPERATION (err u407))
(define-constant ERR_PERMISSION_DENIED (err u408))
(define-constant ERR_TOKEN_INVALID (err u409))
(define-constant ERR_ADDRESS_INVALID (err u410))
(define-constant ERR_ALREADY_MONITORED (err u411))
(define-constant ERR_NOT_MONITORED (err u412))

;; Global registry counter
(define-data-var registry-item-count uint u0)
;; Primary deployer reference
(define-constant REGISTRY_OVERSEER tx-sender)


;; Core data structure for artifact records
(define-map artifact-records
  { item-id: uint }
  {
    label-text: (string-ascii 64),
    owner-address: principal,
    mass-value: uint,
    creation-height: uint,
    source-location: (string-ascii 32),
    metadata-info: (string-ascii 128),
    classification-list: (list 10 (string-ascii 32))
  }
)

;; Owner monitoring preferences
(define-map monitoring-registry
  { owner-addr: principal, item-id: uint }
  {
    monitor-start: uint,
    monitor-update: uint
  }
)

;; Permission management structure
(define-map permission-ledger
  { item-id: uint, granted-to: principal }
  { 
    is-permitted: bool,
    granted-by: principal,
    grant-height: uint
  }
)


;; Read-only: verify entity access rights
(define-read-only (check-access-status (item-id uint) (target-entity principal))
  (ok (entity-has-permission item-id target-entity))
)

;; Public function: change artifact ownership
(define-public (change-artifact-owner (item-id uint) (recipient principal))
  (let
    (
      (rec (unwrap! (map-get? artifact-records { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (artifact-exists item-id) ERR_ITEM_MISSING)
    (asserts! (owns-artifact item-id tx-sender) ERR_FORBIDDEN_ACTION)
    (asserts! (not (is-eq recipient tx-sender)) ERR_TOKEN_INVALID)
    (asserts! (principal-valid recipient) ERR_ADDRESS_INVALID)

    (map-set artifact-records
      { item-id: item-id }
      (merge rec { owner-address: recipient })
    )

    (map-set permission-ledger
      { item-id: item-id, granted-to: recipient }
      {
        is-permitted: true,
        granted-by: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Public function: update artifact information
(define-public (update-artifact-info (item-id uint) (updated-label (string-ascii 64)) (updated-mass uint) 
                                      (updated-source (string-ascii 32)) (updated-metadata (string-ascii 128)) 
                                      (updated-classifications (list 10 (string-ascii 32))))
  (let
    (
      (rec (unwrap! (map-get? artifact-records { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (artifact-exists item-id) ERR_ITEM_MISSING)
    (asserts! (is-eq (get owner-address rec) tx-sender) ERR_FORBIDDEN_ACTION)
    (asserts! (> (len updated-label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len updated-label) u65) ERR_LABEL_INVALID)
    (asserts! (> updated-mass u0) ERR_METRICS_INVALID)
    (asserts! (< updated-mass u1000000000) ERR_METRICS_INVALID)
    (asserts! (> (len updated-source) u0) ERR_SOURCE_INVALID)
    (asserts! (< (len updated-source) u33) ERR_SOURCE_INVALID)
    (asserts! (> (len updated-metadata) u0) ERR_LABEL_INVALID)
    (asserts! (< (len updated-metadata) u129) ERR_LABEL_INVALID)
    (asserts! (classification-set-valid updated-classifications) ERR_LABEL_INVALID)

    (map-set artifact-records
      { item-id: item-id }
      (merge rec { 
        label-text: updated-label, 
        mass-value: updated-mass, 
        source-location: updated-source, 
        metadata-info: updated-metadata, 
        classification-list: updated-classifications 
      })
    )
    (ok true)
  )
)

;; Public function: execute multi-layer authentication
(define-public (perform-auth-check (item-id uint) (auth-code uint) (operation-type (string-ascii 32)))
  (let
    (
      (rec (unwrap! (map-get? artifact-records { item-id: item-id }) ERR_ITEM_MISSING))
      (perm-rec (unwrap! (map-get? permission-ledger { item-id: item-id, granted-to: tx-sender }) ERR_PERMISSION_DENIED))
      (computed-hash (+ item-id block-height (get mass-value rec)))
    )
    (asserts! (artifact-exists item-id) ERR_ITEM_MISSING)
    (asserts! (entity-has-permission item-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len operation-type) u0) ERR_LABEL_INVALID)
    (asserts! (< (len operation-type) u33) ERR_LABEL_INVALID)
    (asserts! (> auth-code u0) ERR_TOKEN_INVALID)

    (asserts! (is-eq (mod computed-hash u1000) (mod auth-code u1000)) ERR_TOKEN_INVALID)

    (map-set permission-ledger
      { item-id: item-id, granted-to: tx-sender }
      (merge perm-rec { grant-height: block-height })
    )

    (ok computed-hash)
  )
)

;; Validation: check if classification tag is valid
(define-private (tag-is-valid (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

;; Validation: verify entire classification list
(define-private (classification-set-valid (tag-set (list 10 (string-ascii 32))))
  (and
    (> (len tag-set) u0)
    (<= (len tag-set) u10)
    (is-eq (len (filter tag-is-valid tag-set)) (len tag-set))
  )
)

;; Check if artifact exists in registry
(define-private (artifact-exists (item-id uint))
  (is-some (map-get? artifact-records { item-id: item-id }))
)

;; Verify ownership of artifact
(define-private (owns-artifact (item-id uint) (addr principal))
  (match (map-get? artifact-records { item-id: item-id })
    rec (is-eq (get owner-address rec) addr)
    false
  )
)

;; Validate principal address format
(define-private (principal-valid (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Check permission status for entity
(define-private (entity-has-permission (item-id uint) (addr principal))
  (match (map-get? permission-ledger { item-id: item-id, granted-to: addr })
    perm-rec (get is-permitted perm-rec)
    false
  )
)

;; Verify monitoring status
(define-private (currently-monitored (item-id uint) (owner-addr principal))
  (is-some (map-get? monitoring-registry { owner-addr: owner-addr, item-id: item-id }))
)

;; Retrieve mass value of artifact
(define-private (get-artifact-mass (item-id uint))
  (default-to u0 
    (get mass-value 
      (map-get? artifact-records { item-id: item-id })
    )
  )
)

;; Public function: register new artifact in system
(define-public (register-new-artifact (label (string-ascii 64)) (mass uint) (source (string-ascii 32)) 
                                       (metadata (string-ascii 128)) (classifications (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get registry-item-count) u1))
    )
    (asserts! (> (len label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len label) u65) ERR_LABEL_INVALID)
    (asserts! (> mass u0) ERR_METRICS_INVALID)
    (asserts! (< mass u1000000000) ERR_METRICS_INVALID)
    (asserts! (> (len source) u0) ERR_SOURCE_INVALID)
    (asserts! (< (len source) u33) ERR_SOURCE_INVALID)
    (asserts! (> (len metadata) u0) ERR_LABEL_INVALID)
    (asserts! (< (len metadata) u129) ERR_LABEL_INVALID)
    (asserts! (classification-set-valid classifications) ERR_LABEL_INVALID)

    (map-insert artifact-records
      { item-id: next-id }
      {
        label-text: label,
        owner-address: tx-sender,
        mass-value: mass,
        creation-height: block-height,
        source-location: source,
        metadata-info: metadata,
        classification-list: classifications
      }
    )

    (map-insert permission-ledger
      { item-id: next-id, granted-to: tx-sender }
      { 
        is-permitted: true,
        granted-by: tx-sender,
        grant-height: block-height
      }
    )
    (var-set registry-item-count next-id)
    (ok next-id)
  )
)

;; Public function: remove entity permission
(define-public (remove-access-permission (item-id uint) (target-entity principal))
  (let
    (
      (rec (unwrap! (map-get? artifact-records { item-id: item-id }) ERR_ITEM_MISSING))
      (perm-rec (unwrap! (map-get? permission-ledger { item-id: item-id, granted-to: target-entity }) ERR_FORBIDDEN_ACTION))
    )
    (asserts! (artifact-exists item-id) ERR_ITEM_MISSING)
    (asserts! (owns-artifact item-id tx-sender) ERR_FORBIDDEN_ACTION)
    (asserts! (not (is-eq target-entity tx-sender)) ERR_TOKEN_INVALID)

    (map-delete permission-ledger { item-id: item-id, granted-to: target-entity })
    (if (currently-monitored item-id target-entity)
      (map-delete monitoring-registry { owner-addr: target-entity, item-id: item-id })
      true
    )
    (ok true)
  )
)

;; Public function: create audit record
(define-public (create-audit-record (item-id uint) (category (string-ascii 32)) (description (string-ascii 96)))
  (let
    (
      (rec (unwrap! (map-get? artifact-records { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (artifact-exists item-id) ERR_ITEM_MISSING)
    (asserts! (entity-has-permission item-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len category) u0) ERR_LABEL_INVALID)
    (asserts! (< (len category) u33) ERR_LABEL_INVALID)
    (asserts! (> (len description) u0) ERR_LABEL_INVALID)
    (asserts! (< (len description) u97) ERR_LABEL_INVALID)

    (map-set permission-ledger
      { item-id: item-id, granted-to: tx-sender }
      { 
        is-permitted: true,
        granted-by: tx-sender,
        grant-height: block-height
      }
    )

    (ok block-height)
  )
)

;; Public function: verify artifact data integrity
(define-public (verify-artifact-integrity (item-id uint))
  (let
    (
      (rec (unwrap! (map-get? artifact-records { item-id: item-id }) ERR_ITEM_MISSING))
      (owner-perm (map-get? permission-ledger { item-id: item-id, granted-to: (get owner-address rec) }))
    )
    (asserts! (artifact-exists item-id) ERR_ITEM_MISSING)
    (asserts! (owns-artifact item-id tx-sender) ERR_FORBIDDEN_ACTION)

    (asserts! (is-some owner-perm) ERR_PERMISSION_DENIED)
    (asserts! (and (> (len (get label-text rec)) u0) (< (len (get label-text rec)) u65)) ERR_LABEL_INVALID)
    (asserts! (and (> (get mass-value rec) u0) (< (get mass-value rec) u1000000000)) ERR_METRICS_INVALID)
    (asserts! (and (> (len (get source-location rec)) u0) (< (len (get source-location rec)) u33)) ERR_SOURCE_INVALID)
    (asserts! (and (> (len (get metadata-info rec)) u0) (< (len (get metadata-info rec)) u129)) ERR_LABEL_INVALID)
    (asserts! (classification-set-valid (get classification-list rec)) ERR_LABEL_INVALID)

    (ok true)
  )
)

;; Public function: emergency ownership override by overseer
(define-public (overseer-ownership-override (item-id uint) (new-owner principal) (justification (string-ascii 64)))
  (let
    (
      (rec (unwrap! (map-get? artifact-records { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (is-eq tx-sender REGISTRY_OVERSEER) ERR_FORBIDDEN_ACTION)
    (asserts! (artifact-exists item-id) ERR_ITEM_MISSING)
    (asserts! (principal-valid new-owner) ERR_ADDRESS_INVALID)
    (asserts! (> (len justification) u0) ERR_LABEL_INVALID)
    (asserts! (< (len justification) u65) ERR_LABEL_INVALID)
    (asserts! (not (is-eq new-owner (get owner-address rec))) ERR_TOKEN_INVALID)

    (map-set artifact-records
      { item-id: item-id }
      (merge rec { owner-address: new-owner })
    )

    (map-set permission-ledger
      { item-id: item-id, granted-to: new-owner }
      {
        is-permitted: true,
        granted-by: REGISTRY_OVERSEER,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

