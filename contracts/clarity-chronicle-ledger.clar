;; chronicle-memento-overseer-possession

;; ========================================
;; ERROR CODE DEFINITIONS
;; ========================================
(define-constant ERR_ITEM_NOT_FOUND (err u301))
(define-constant ERR_ITEM_ALREADY_EXISTS (err u302))
(define-constant ERR_INVALID_NAME (err u303))
(define-constant ERR_INVALID_MASS (err u304))
(define-constant ERR_UNAUTHORIZED (err u305))
(define-constant ERR_INVALID_SOURCE (err u306))
(define-constant ERR_FORBIDDEN_ACTION (err u307))
(define-constant ERR_VIEW_DENIED (err u308))
(define-constant ERR_BREACH_DETECTED (err u309))
(define-constant ERR_INVALID_OWNER (err u310))
(define-constant ERR_WISH_EXISTS (err u311))
(define-constant ERR_WISH_NOT_FOUND (err u312))

;; ========================================
;; CORE ITEM REGISTRY
;; ========================================
(define-map chronicle-ledger
  { item-id: uint }
  {
    item-name: (string-ascii 64),
    owner-address: principal,
    mass-grams: uint,
    registration-height: uint,
    source-location: (string-ascii 32),
    description-text: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; ========================================
;; OWNER WISHLIST REGISTRY
;; ========================================
(define-map owner-wishlist
  { owner-address: principal, item-id: uint }
  {
    added-at-height: uint,
    updated-at-height: uint
  }
)

;; ========================================
;; CONTRACT ADMINISTRATOR
;; ========================================
(define-constant CONTRACT_ADMIN tx-sender)

;; ========================================
;; VIEW PERMISSION REGISTRY
;; ========================================
(define-map view-permissions
  { item-id: uint, viewer-address: principal }
  {
    can-view: bool,
    granted-by: principal,
    granted-at-height: uint
  }
)

;; ========================================
;; GLOBAL ITEM COUNTER
;; ========================================
(define-data-var item-counter uint u0)

;; ========================================
;; ITEM MODIFICATION FUNCTIONS
;; ========================================

(define-public (update-item-details (item-id uint) (new-name (string-ascii 64)) (new-mass uint) 
                                     (new-source (string-ascii 32)) (new-description (string-ascii 128)) 
                                     (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (item-data (unwrap! (map-get? chronicle-ledger { item-id: item-id }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (item-exists? item-id) ERR_ITEM_NOT_FOUND)
    (asserts! (is-eq (get owner-address item-data) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len new-name) u0) ERR_INVALID_NAME)
    (asserts! (< (len new-name) u65) ERR_INVALID_NAME)
    (asserts! (> new-mass u0) ERR_INVALID_MASS)
    (asserts! (< new-mass u1000000000) ERR_INVALID_MASS)
    (asserts! (> (len new-source) u0) ERR_INVALID_SOURCE)
    (asserts! (< (len new-source) u33) ERR_INVALID_SOURCE)
    (asserts! (> (len new-description) u0) ERR_INVALID_NAME)
    (asserts! (< (len new-description) u129) ERR_INVALID_NAME)
    (asserts! (are-tags-valid? new-tags) ERR_INVALID_NAME)

    (map-set chronicle-ledger
      { item-id: item-id }
      (merge item-data { 
        item-name: new-name, 
        mass-grams: new-mass, 
        source-location: new-source, 
        description-text: new-description, 
        category-tags: new-tags 
      })
    )
    (ok true)
  )
)

(define-public (transfer-item-ownership (item-id uint) (new-owner principal))
  (let
    (
      (item-data (unwrap! (map-get? chronicle-ledger { item-id: item-id }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (item-exists? item-id) ERR_ITEM_NOT_FOUND)
    (asserts! (is-item-owner? item-id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_BREACH_DETECTED)
    (asserts! (is-valid-principal? new-owner) ERR_INVALID_OWNER)

    (map-set chronicle-ledger
      { item-id: item-id }
      (merge item-data { owner-address: new-owner })
    )

    (map-set view-permissions
      { item-id: item-id, viewer-address: new-owner }
      {
        can-view: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (delete-item-record (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? chronicle-ledger { item-id: item-id }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (item-exists? item-id) ERR_ITEM_NOT_FOUND)
    (asserts! (is-eq (get owner-address item-data) tx-sender) ERR_UNAUTHORIZED)

    (map-delete chronicle-ledger { item-id: item-id })
    (ok true)
  )
)

;; ========================================
;; ADVANCED SECURITY OPERATIONS
;; ========================================

(define-public (perform-multilayer-check (item-id uint) (auth-code uint) (operation-name (string-ascii 32)))
  (let
    (
      (item-data (unwrap! (map-get? chronicle-ledger { item-id: item-id }) ERR_ITEM_NOT_FOUND))
      (permission-data (unwrap! (map-get? view-permissions { item-id: item-id, viewer-address: tx-sender }) ERR_VIEW_DENIED))
      (computed-hash (+ item-id block-height (get mass-grams item-data)))
    )
    (asserts! (item-exists? item-id) ERR_ITEM_NOT_FOUND)
    (asserts! (has-view-permission? item-id tx-sender) ERR_VIEW_DENIED)
    (asserts! (> (len operation-name) u0) ERR_INVALID_NAME)
    (asserts! (< (len operation-name) u33) ERR_INVALID_NAME)
    (asserts! (> auth-code u0) ERR_BREACH_DETECTED)

    (asserts! (is-eq (mod computed-hash u1000) (mod auth-code u1000)) ERR_BREACH_DETECTED)

    (map-set view-permissions
      { item-id: item-id, viewer-address: tx-sender }
      (merge permission-data { granted-at-height: block-height })
    )

    (ok computed-hash)
  )
)

(define-public (create-audit-log (item-id uint) (log-category (string-ascii 32)) (log-content (string-ascii 96)))
  (let
    (
      (item-data (unwrap! (map-get? chronicle-ledger { item-id: item-id }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (item-exists? item-id) ERR_ITEM_NOT_FOUND)
    (asserts! (has-view-permission? item-id tx-sender) ERR_VIEW_DENIED)
    (asserts! (> (len log-category) u0) ERR_INVALID_NAME)
    (asserts! (< (len log-category) u33) ERR_INVALID_NAME)
    (asserts! (> (len log-content) u0) ERR_INVALID_NAME)
    (asserts! (< (len log-content) u97) ERR_INVALID_NAME)

    (map-set view-permissions
      { item-id: item-id, viewer-address: tx-sender }
      { 
        can-view: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (verify-item-integrity (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? chronicle-ledger { item-id: item-id }) ERR_ITEM_NOT_FOUND))
      (owner-permission (map-get? view-permissions { item-id: item-id, viewer-address: (get owner-address item-data) }))
    )
    (asserts! (item-exists? item-id) ERR_ITEM_NOT_FOUND)
    (asserts! (is-item-owner? item-id tx-sender) ERR_UNAUTHORIZED)

    (asserts! (is-some owner-permission) ERR_VIEW_DENIED)
    (asserts! (and (> (len (get item-name item-data)) u0) (< (len (get item-name item-data)) u65)) ERR_INVALID_NAME)
    (asserts! (and (> (get mass-grams item-data) u0) (< (get mass-grams item-data) u1000000000)) ERR_INVALID_MASS)
    (asserts! (and (> (len (get source-location item-data)) u0) (< (len (get source-location item-data)) u33)) ERR_INVALID_SOURCE)
    (asserts! (and (> (len (get description-text item-data)) u0) (< (len (get description-text item-data)) u129)) ERR_INVALID_NAME)
    (asserts! (are-tags-valid? (get category-tags item-data)) ERR_INVALID_NAME)

    (ok true)
  )
)

(define-public (emergency-ownership-transfer (item-id uint) (new-owner principal) (reason (string-ascii 64)))
  (let
    (
      (item-data (unwrap! (map-get? chronicle-ledger { item-id: item-id }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender CONTRACT_ADMIN) ERR_UNAUTHORIZED)
    (asserts! (item-exists? item-id) ERR_ITEM_NOT_FOUND)
    (asserts! (is-valid-principal? new-owner) ERR_INVALID_OWNER)
    (asserts! (> (len reason) u0) ERR_INVALID_NAME)
    (asserts! (< (len reason) u65) ERR_INVALID_NAME)
    (asserts! (not (is-eq new-owner (get owner-address item-data))) ERR_BREACH_DETECTED)

    (map-set chronicle-ledger
      { item-id: item-id }
      (merge item-data { owner-address: new-owner })
    )

    (map-set view-permissions
      { item-id: item-id, viewer-address: new-owner }
      {
        can-view: true,
        granted-by: CONTRACT_ADMIN,
        granted-at-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (reset-all-permissions (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? chronicle-ledger { item-id: item-id }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (item-exists? item-id) ERR_ITEM_NOT_FOUND)
    (asserts! (is-item-owner? item-id tx-sender) ERR_UNAUTHORIZED)

    (map-set view-permissions
      { item-id: item-id, viewer-address: tx-sender }
      { 
        can-view: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; INTERNAL HELPER FUNCTIONS
;; ========================================

(define-private (item-exists? (item-id uint))
  (is-some (map-get? chronicle-ledger { item-id: item-id }))
)

(define-private (is-item-owner? (item-id uint) (owner-address principal))
  (match (map-get? chronicle-ledger { item-id: item-id })
    item-data (is-eq (get owner-address item-data) owner-address)
    false
  )
)

(define-private (is-valid-principal? (owner-address principal))
  (not (is-eq owner-address 'ST000000000000000000002AMW42H))
)

(define-private (has-view-permission? (item-id uint) (viewer-address principal))
  (match (map-get? view-permissions { item-id: item-id, viewer-address: viewer-address })
    permission-data (get can-view permission-data)
    false
  )
)

(define-private (is-item-in-wishlist? (item-id uint) (owner-address principal))
  (is-some (map-get? owner-wishlist { owner-address: owner-address, item-id: item-id }))
)

(define-private (get-item-mass (item-id uint))
  (default-to u0 
    (get mass-grams 
      (map-get? chronicle-ledger { item-id: item-id })
    )
  )
)

;; ========================================
;; CATEGORY TAG VALIDATION
;; ========================================

(define-private (is-valid-tag? (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (are-tags-valid? (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter is-valid-tag? tags)) (len tags))
  )
)

;; ========================================
;; ITEM REGISTRATION FUNCTION
;; ========================================

(define-public (catalog-new-item (name (string-ascii 64)) (mass uint) (source (string-ascii 32)) 
                                  (description (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (new-item-id (+ (var-get item-counter) u1))
    )
    (asserts! (> (len name) u0) ERR_INVALID_NAME)
    (asserts! (< (len name) u65) ERR_INVALID_NAME)
    (asserts! (> mass u0) ERR_INVALID_MASS)
    (asserts! (< mass u1000000000) ERR_INVALID_MASS)
    (asserts! (> (len source) u0) ERR_INVALID_SOURCE)
    (asserts! (< (len source) u33) ERR_INVALID_SOURCE)
    (asserts! (> (len description) u0) ERR_INVALID_NAME)
    (asserts! (< (len description) u129) ERR_INVALID_NAME)
    (asserts! (are-tags-valid? tags) ERR_INVALID_NAME)

    (map-insert chronicle-ledger
      { item-id: new-item-id }
      {
        item-name: name,
        owner-address: tx-sender,
        mass-grams: mass,
        registration-height: block-height,
        source-location: source,
        description-text: description,
        category-tags: tags
      }
    )

    (map-insert view-permissions
      { item-id: new-item-id, viewer-address: tx-sender }
      { 
        can-view: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )
    (var-set item-counter new-item-id)
    (ok new-item-id)
  )
)

;; ========================================
;; WISHLIST MANAGEMENT FUNCTIONS
;; ========================================

(define-public (add-item-to-wishlist (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? chronicle-ledger { item-id: item-id }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (item-exists? item-id) ERR_ITEM_NOT_FOUND)
    (asserts! (has-view-permission? item-id tx-sender) ERR_VIEW_DENIED)
    (asserts! (not (is-item-in-wishlist? item-id tx-sender)) ERR_WISH_EXISTS)

    (map-insert owner-wishlist
      { owner-address: tx-sender, item-id: item-id }
      {
        added-at-height: block-height,
        updated-at-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (remove-item-from-wishlist (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? chronicle-ledger { item-id: item-id }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (item-exists? item-id) ERR_ITEM_NOT_FOUND)
    (asserts! (is-item-in-wishlist? item-id tx-sender) ERR_WISH_NOT_FOUND)

    (map-delete owner-wishlist { owner-address: tx-sender, item-id: item-id })
    (ok true)
  )
)

;; ========================================
;; VIEW PERMISSION MANAGEMENT
;; ========================================

(define-public (grant-view-permission (item-id uint) (viewer-address principal))
  (let
    (
      (item-data (unwrap! (map-get? chronicle-ledger { item-id: item-id }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (item-exists? item-id) ERR_ITEM_NOT_FOUND)
    (asserts! (is-item-owner? item-id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq viewer-address tx-sender)) ERR_BREACH_DETECTED)

    (map-set view-permissions
      { item-id: item-id, viewer-address: viewer-address }
      { 
        can-view: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-view-permission (item-id uint) (viewer-address principal))
  (let
    (
      (item-data (unwrap! (map-get? chronicle-ledger { item-id: item-id }) ERR_ITEM_NOT_FOUND))
      (permission-data (unwrap! (map-get? view-permissions { item-id: item-id, viewer-address: viewer-address }) ERR_UNAUTHORIZED))
    )
    (asserts! (item-exists? item-id) ERR_ITEM_NOT_FOUND)
    (asserts! (is-item-owner? item-id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq viewer-address tx-sender)) ERR_BREACH_DETECTED)

    (map-delete view-permissions { item-id: item-id, viewer-address: viewer-address })
    (if (is-item-in-wishlist? item-id viewer-address)
      (map-delete owner-wishlist { owner-address: viewer-address, item-id: item-id })
      true
    )
    (ok true)
  )
)



